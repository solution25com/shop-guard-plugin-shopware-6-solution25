<?php declare(strict_types=1);

namespace Solu1Guard25\Configuration;

use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Shopware\Core\System\SystemConfig\Event\BeforeSystemConfigMultipleChangedEvent;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Psr\Log\LoggerInterface;
use Shopware\Core\System\SystemConfig\Event\SystemConfigMultipleChangedEvent;
use Solu1Guard25\Authentication\TwoFactor\SecretCipher;
use Solu1Guard25\ConfigLock\ConfigLockService;
use Solu1Guard25\ConfigLock\ConfigSchema;
use Solu1Guard25\ConfigLock\ConfigurationLockedException;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Network\TrustedNetworkMatcher;
use Symfony\Component\Console\ConsoleEvents;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;

/**
 * Central backend enforcement for every write to this plugin's settings, whichever API, UI or command performs it
 * (all writes go through SystemConfigService::setMultiple, which dispatches this event once with all values before
 * any row is written, so a rejection is all-or-nothing):
 *
 * 1. Configuration Lock (P2.2): allowed only in the trusted CLI scope, for installation defaults of unset keys, or while
 *    the server-managed lock is unlocked. Evaluated under a cross-instance named lock, fail closed.
 * 2. Authorization: Administration/API writes need an administrator.
 * 3. Validation: type, range and cross-field rules; unknown keys are rejected.
 */
final class ValidateSecurityConfiguration implements EventSubscriberInterface
{
    public const PREFIX = 'Solu1Guard25.config.';

    public function __construct(
        private readonly TrustedNetworkMatcher $networks,
        private readonly SecretCipher $cipher,
        private readonly RequestStack $requests,
        private readonly SystemConfigService $config,
        private readonly ?ConfigLockService $lock = null,
        private readonly ?ConfigSchema $schema = null,
        private readonly ?LoggerInterface $securityLogger = null,
        private readonly ?ActorResolver $actors = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            BeforeSystemConfigMultipleChangedEvent::class => 'validate',
            // Release the cross-instance write lock once the write is done (or the process ends).
            SystemConfigMultipleChangedEvent::class => 'release',
            KernelEvents::TERMINATE => 'release',
            KernelEvents::EXCEPTION => ['release', -1000],
            ConsoleEvents::TERMINATE => 'release',
            // Long-running workers: never keep the named lock past one message (review finding P2-2).
            \Symfony\Component\Messenger\Event\WorkerMessageHandledEvent::class => 'release',
            \Symfony\Component\Messenger\Event\WorkerMessageFailedEvent::class => 'release',
        ];
    }

    public function release(): void
    {
        $this->lock?->releaseWriteLock();
    }

    public function validate(BeforeSystemConfigMultipleChangedEvent $event): void
    {
        $this->rejectCollationAliases(array_map('strval', array_keys($event->getConfig())));
        $ours = array_filter($event->getConfig(), static fn ($key) => ConfigSchema::isProtectedKey((string) $key), ARRAY_FILTER_USE_KEY);
        if ($ours === []) {
            return;
        }
        // Padded, differently cased or parent keys would bypass every rule below (core trims after this event, the
        // column collation is case-insensitive, parent keys override the nested tree): never allowed, from anyone.
        // Only the exact key of a known field is accepted (accent/ß variants of field names included, review re-check P0).
        $malformed = array_filter(array_keys($ours), fn ($key) => $this->schema !== null
            ? !$this->schema->isCanonicalKey((string) $key)
            : (!str_starts_with((string) $key, self::PREFIX) || trim((string) $key) !== (string) $key || substr_count(substr((string) $key, strlen(self::PREFIX)), '.') > 0));
        if ($malformed !== []) {
            $this->reject(array_map('strval', $malformed), 'non-canonical security setting key');

            throw new BadRequestHttpException('Invalid security configuration key: ' . implode(', ', array_map('strval', $malformed)));
        }
        if ($event->getSalesChannelId() !== null) {
            $this->reject(array_keys($ours), 'sales-channel specific value');

            throw new BadRequestHttpException('Administration security settings must be global.');
        }
        $stored = $this->schema?->storedValues();
        $current = fn (string $key) => $stored === null ? $this->config->get($key) : ($stored[substr($key, strlen(self::PREFIX))] ?? null);
        $changed = array_filter($ours, fn ($value, $key) => $value !== $current((string) $key), ARRAY_FILTER_USE_BOTH);
        try {
            if ($changed !== []) {
                $this->enforceLock($changed);
                $this->authorize();
                // Deleting a row makes parts of the runtime read the setting as "off" while the Security Center would
                // show the default (review finding P2-4): request callers set values, the CLI resets to the default.
                if ($this->requests->getMainRequest() !== null && !$this->lock?->isTrusted() && in_array(null, $changed, true)) {
                    throw new BadRequestHttpException('Security settings cannot be deleted; save the desired value instead (bin/console solution25:guard25:config:reset restores a default).');
                }
            }
            $this->validateValues($ours);
            $this->preventAllowlistLockout($ours, $changed);
        } catch (\Throwable $e) {
            $this->lock?->releaseWriteLock();

            throw $e;
        }
    }

    /** @param list<string> $keys */
    private function rejectCollationAliases(array $keys): void
    {
        if ($this->schema === null || $keys === []) {
            return;
        }
        $aliased = [];
        foreach ($this->schema->storedKeysMatching($keys) as $stored) {
            if (ConfigSchema::isProtectedKey($stored) && !in_array($stored, $keys, true)) {
                $aliased[] = $stored;
            }
        }
        if ($aliased !== []) {
            $this->reject($aliased, 'key spelling that the database resolves to a security setting');

            throw new BadRequestHttpException('Invalid security configuration key spelling for: ' . implode(', ', $aliased));
        }
    }

    /**
     * @param array<string, mixed> $changed
     */
    private function enforceLock(array $changed): void
    {
        if ($this->lock === null) {
            return;
        }
        $state = $this->lock->acquireWriteLock();
        if (!$this->lock->holdsWriteLock() && $this->lock->isTrusted()) {
            throw new \RuntimeException('Another security configuration change is in progress; try again.');
        }
        if ($this->lock->holdsWriteLock() && ($this->lock->isTrusted() || $this->isInstallationDefault($changed) || $state->writable() || !$this->lock->enforced())) {
            return;
        }
        $this->lock->releaseWriteLock();
        $this->reject(array_keys($changed), 'configuration locked (' . $state->mode . ', source ' . $state->source . ')');

        throw $this->requests->getMainRequest() !== null ? ConfigurationLockedException::locked() : ConfigurationLockedException::lockedForCli();
    }

    /**
     * Plugin installation/update writes the config.xml default of keys that are not stored yet. That can never weaken
     * a protection (the effective value is already the default), so it is allowed while locked.
     *
     * @param array<string, mixed> $changed
     */
    private function isInstallationDefault(array $changed): bool
    {
        if ($this->schema === null) {
            return false;
        }
        $stored = $this->schema->storedValues();
        foreach ($changed as $key => $value) {
            $name = substr((string) $key, strlen(self::PREFIX));
            $field = $this->schema->field($name);
            if ($field === null || array_key_exists($name, $stored) || $value === null || $value !== $field['default']) {
                return false;
            }
        }

        return true;
    }

    /** @param list<string> $keys */
    private function reject(array $keys, string $reason): void
    {
        if ($this->securityLogger === null) {
            return;
        }
        $names = array_map(static fn (string $k) => substr($k, strlen(self::PREFIX)), $keys);
        $known = $this->schema === null ? $names : array_filter($names, fn (string $n) => $this->schema->has($n));
        $lockLike = array_filter(array_diff($names, $known), static fn (string $n) => (bool) preg_match('/lock/i', $n));
        $actor = $this->requests->getMainRequest() !== null && $this->actors !== null
            ? $this->actors->resolve() : ['actor' => ConfigLockService::cliActor(), 'actor_id' => null, 'source' => 'CLI'];
        $this->securityLogger->warning('Security configuration change rejected', array_filter([
            'event' => $lockLike !== [] ? 'config_lock.modification_attempted' : 'configuration.write_rejected',
            'setting' => mb_substr(implode(', ', $names), 0, 200), 'result' => $reason,
            'actor' => $actor['actor'] ?? null, 'actor_id' => $actor['actor_id'] ?? null, 'source' => $actor['source'] ?? null,
            'client_ip' => $this->requests->getMainRequest()?->getClientIp(), 'severity' => $lockLike !== [] ? 'high' : 'medium',
        ], static fn ($v) => $v !== null && $v !== ''));
    }

    /** @param array<string, mixed> $values */
    private function validateValues(array $values): void
    {
        foreach ($values as $key => $value) {
            if ($value === null) {
                continue; // reset to default
            }
            $name = substr((string) $key, strlen(self::PREFIX));
            if (!$this->isValid($name, $value)) {
                if ($this->schema !== null && !$this->schema->has($name)) {
                    $this->reject([(string) $key], 'unknown setting');
                }

                throw new BadRequestHttpException('Invalid security configuration: ' . $name);
            }
            if ($name === 'twoFactorMode' && $value !== 'disabled' && !$this->cipher->isConfigured()) {
                throw new BadRequestHttpException('Set ' . SecretCipher::ENV . ' before enabling two-factor authentication.');
            }
        }
    }

    public function isValid(string $name, mixed $value): bool
    {
        $special = match ($name) {
            'notificationMinSeverity' => in_array($value, ['low', 'medium', 'high', 'critical'], true),
            'notificationRecipients' => $this->validRecipients($value),
            'twoFactorMode' => in_array($value, ['disabled', 'optional', 'required', 'required_admins'], true),
            'trustedNetworks' => $this->validNetworks($value),
            'adminAllowlist' => $this->validNetworks($value),
            'weakPasswordAuditDepth' => in_array($value, \Solu1Guard25\Password\WeakPasswordWordlist::DEPTHS, true),
            'alertSlackUrl', 'alertTeamsUrl', 'alertWebhookUrl', 'alertWebhookSecret' => \Solu1Guard25\Notification\AlertChannels::validSetting($name, $value),
            default => null,
        };
        if ($special !== null) {
            return $special;
        }
        // Generic rules from config.xml: every bool/int field is covered automatically; unknown keys are rejected.
        $field = $this->schema?->field($name);
        if ($field === null) {
            return false;
        }

        return match ($field['type']) {
            'bool' => is_bool($value),
            'int' => is_int($value) && $field['range'] !== null && $value >= $field['range'][0] && $value <= $field['range'][1],
            default => false, // every text/select field needs an explicit rule above
        };
    }

    private function authorize(): void
    {
        $request = $this->requests->getMainRequest();
        // Plugin lifecycle and CLI writes are operator actions; the UI and API
        // settings endpoints are where Administration users change values.
        if ($request === null || (!str_starts_with($request->getPathInfo(), '/api/_action/system-config')
            && !str_starts_with($request->getPathInfo(), '/api/_action/s25-guard25/'))) {
            return;
        }
        $context = $request->attributes->get(PlatformRequest::ATTRIBUTE_CONTEXT_OBJECT);
        $source = $context instanceof Context ? $context->getSource() : null;
        if (!$source instanceof AdminApiSource || !$source->isAdmin()) {
            throw new AccessDeniedHttpException('Only administrators may change Administration security settings.');
        }
    }

    /**
     * @param array<string, mixed> $values
     * @param array<string, mixed> $changed
     */
    private function preventAllowlistLockout(array $values, array $changed): void
    {
        $enabledKey = \Solu1Guard25\Network\AdminAllowlist::ENABLED;
        $networksKey = \Solu1Guard25\Network\AdminAllowlist::NETWORKS;
        if (!array_key_exists($enabledKey, $changed) && !array_key_exists($networksKey, $changed)) {
            return;
        }
        $enabled = array_key_exists($enabledKey, $values) ? $values[$enabledKey] === true : $this->config->getBool($enabledKey);
        $entries = $this->networks->parseEntries(array_key_exists($networksKey, $values) ? (string) ($values[$networksKey] ?? '') : $this->config->getString($networksKey));
        if ($enabled && $entries === []) {
            throw new BadRequestHttpException('The Administration network allowlist needs at least one network; otherwise nobody can use the Administration.');
        }
        $request = $this->requests->getMainRequest();
        if ($entries === [] || ($request === null) || $this->lock?->isTrusted()) {
            return;
        }
        if (!$this->networks->matches($request->getClientIp(), $entries)) {
            throw new BadRequestHttpException(sprintf('Your current IP address (%s) is not in the Administration network allowlist: saving it would lock you out. Add your network first, or change it on the server (bin/console solution25:guard25:config:set).', (string) $request->getClientIp()));
        }
    }

    private function validNetworks(mixed $value): bool
    {
        if (!is_string($value) || strlen($value) > 16000) {
            return false;
        }
        foreach (preg_split('/[\r\n,]+/', $value) ?: [] as $entry) {
            if (trim($entry) !== '' && !$this->networks->isValidEntry(trim($entry))) {
                return false;
            }
        }

        return true;
    }

    private function validRecipients(mixed $value): bool
    {
        if (!is_string($value) || strlen($value) > 4000) {
            return false;
        }
        foreach (preg_split('/[\s,;]+/', $value) ?: [] as $entry) {
            if (trim($entry) !== '' && filter_var(trim($entry), FILTER_VALIDATE_EMAIL) === false) {
                return false;
            }
        }

        return true;
    }

}
