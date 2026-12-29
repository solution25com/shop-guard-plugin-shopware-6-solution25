<?php declare(strict_types=1);

namespace Solu1Guard25\Audit;

use Shopware\Core\System\SystemConfig\Event\BeforeSystemConfigMultipleChangedEvent;
use Shopware\Core\System\SystemConfig\Event\SystemConfigChangedEvent;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Monitoring\AdminChangeSubscriber;
use Solu1Guard25\Notification\NotificationSettings;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Records every change of this plugin's settings with the acting user, safe old
 * and new values and a severity: weakening a protection is "high".
 */
final class ConfigurationAuditSubscriber implements EventSubscriberInterface
{
    private const PREFIX = 'Solu1Guard25.config.';
    private const MODE_RANK = ['disabled' => 0, 'optional' => 1, 'required_admins' => 2, 'required' => 3];
    private const SEVERITY_RANK = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];

    /** @var array<string, mixed> old values captured before the write */
    private array $before = [];

    public function __construct(
        private readonly \Psr\Log\LoggerInterface $logger,
        private readonly ActorResolver $actors,
        private readonly SystemConfigService $config,
        private readonly ?\Solu1Guard25\ConfigLock\ConfigSchema $schema = null,
        private readonly ?\Solu1Guard25\ConfigLock\ConfigLockService $lock = null,
        private readonly ?\Solu1Guard25\Configuration\SensitiveSettingCipher $cipher = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            BeforeSystemConfigMultipleChangedEvent::class => ['capture', 100],
            SystemConfigChangedEvent::class => 'changed',
        ];
    }

    public function capture(BeforeSystemConfigMultipleChangedEvent $event): void
    {
        $this->before = []; // never carry values over from a rejected earlier write (long-running processes)
        if ($event->getSalesChannelId() !== null) {
            return;
        }
        foreach (array_keys($event->getConfig()) as $key) {
            if (str_starts_with($key, self::PREFIX)) {
                $this->before[$key] = $this->config->get($key);
            }
        }
    }

    public function changed(SystemConfigChangedEvent $event): void
    {
        $key = $event->getKey();
        if (!str_starts_with($key, self::PREFIX) || $event->getSalesChannelId() !== null) {
            return;
        }
        $captured = array_key_exists($key, $this->before);
        $old = $captured ? $this->before[$key] : null;
        unset($this->before[$key]);
        $new = $event->getValue();
        // Shopware dispatches this for every saved key; the settings form saves all fields.
        if ($captured && json_encode($old) === json_encode($new)) {
            return;
        }
        $name = substr($key, strlen(self::PREFIX));
        if (($this->schema?->field($name)['sensitive'] ?? false) && $captured && $this->reveal($old) === $this->reveal($new)) {
            return;
        }
        [$severity, $oldText, $newText, $changes] = $this->describe($name, $old, $new);
        if ($this->schema?->isWeakening($name, $old, $new) && self::SEVERITY_RANK[$severity] < self::SEVERITY_RANK['high']) {
            $severity = 'high';
        }
        $actor = $this->actors->resolve();
        $lockContext = null;
        if ($this->lock !== null) {
            $lockContext = $this->lock->isTrusted() ? 'trusted CLI change' : 'changed while configuration ' . $this->lock->state()->mode;
        }

        $this->logger->info('Security configuration changed', array_filter([
            'event' => 'configuration.changed',
            'setting' => $key,
            'severity' => $severity,
            'old_value' => $oldText,
            'new_value' => $newText,
            'changes' => $changes,
            'result' => $lockContext,
            'actor' => $actor['actor'],
            'actor_id' => $actor['actor_id'],
            'source' => $actor['source'],
        ], static fn ($v) => $v !== null && $v !== ''));
    }

    /** @return array{0: string, 1: ?string, 2: ?string, 3: ?string} */
    private function describe(string $name, mixed $old, mixed $new): array
    {
        $bool = static fn (mixed $v): string => $v ? 'on' : 'off';
        if ($this->schema?->field($name)['sensitive'] ?? false) {
            return $this->describeSensitive($name, $old, $new);
        }
        switch (true) {
            case $name === 'twoFactorMode':
                $weaker = (self::MODE_RANK[(string) $new] ?? 0) < (self::MODE_RANK[(string) ($old ?? 'disabled')] ?? 0);

                return [$weaker ? 'high' : 'low', (string) ($old ?? 'disabled'), (string) $new, null];
            case $name === 'blockPersonalApiKeys' || $name === 'notificationsEnabled' || str_starts_with($name, 'notify')
                || in_array($name, ['protectLogin', 'sensitiveActions', 'leakedPasswordCheck', 'weakPasswordAuditEnabled', 'automaticScans', 'advisoryCheckEnabled', 'storefrontLoginProtection', 'probeBlocking', 'offsiteLogEnabled'], true):
                return [$old && !$new ? 'high' : 'low', $bool($old), $bool($new), null];
            case in_array($name, ['loginThreshold', 'enrollmentGraceDays', 'twoFactorSessionHours', 'authFailedTotpThreshold', 'notificationCooldownMinutes'], true):
                return [(int) $new > (int) $old ? 'medium' : 'low', $old === null ? null : (string) $old, (string) $new, null];
            case in_array($name, ['lockMinutes', 'auditRetentionDays', 'ipRetentionDays'], true):
                return [(int) $new < (int) $old ? 'medium' : 'low', $old === null ? null : (string) $old, (string) $new, null];
            case $name === 'notificationMinSeverity':
                return [(self::SEVERITY_RANK[(string) $new] ?? 1) > (self::SEVERITY_RANK[(string) $old] ?? 1) ? 'medium' : 'low', (string) $old, (string) $new, null];
            case $name === 'trustedNetworks':
                [$added, $removed] = $this->listDiff(self::lines((string) $old), self::lines((string) $new));

                return [$added ? 'high' : 'low', null, null, $this->listChanges($added, $removed)];
            case $name === 'notificationRecipients':
                $mask = static fn (array $l) => array_map(AdminChangeSubscriber::maskEmail(...), $l);
                [$added, $removed] = $this->listDiff(NotificationSettings::parseRecipients((string) $old), NotificationSettings::parseRecipients((string) $new));

                return [$removed ? 'high' : 'medium', null, null, $this->listChanges($mask($added), $mask($removed))];
            default:
                return ['low', is_scalar($old) ? (string) $old : null, is_scalar($new) ? (string) $new : null, null];
        }
    }

    /** @return array{0: string, 1: string, 2: string, 3: null} */
    private function describeSensitive(string $name, mixed $old, mixed $new): array
    {
        $set = static fn (mixed $value): bool => \is_string($value) && trim($value) !== '';
        $show = function (mixed $value) use ($set, $name): string {
            if (!$set($value)) {
                return 'not set';
            }
            $plain = $this->reveal($value);
            $host = $plain !== null && str_ends_with($name, 'Url') ? parse_url($plain, \PHP_URL_HOST) : null;

            return \is_string($host) && $host !== '' ? 'set (' . mb_substr(strtolower($host), 0, 200) . ')' : 'set';
        };
        $oldText = $show($old);
        $newText = $show($new);
        if ($oldText === $newText && $set($new)) {
            $newText .= ', changed';
        }

        return [$set($old) && !$set($new) ? 'high' : 'medium', $oldText, $newText, null];
    }

    private function reveal(mixed $value): ?string
    {
        if ($this->cipher !== null) {
            return $this->cipher->reveal($value);
        }

        return \is_string($value) && trim($value) !== '' && !\Solu1Guard25\Configuration\SensitiveSettingCipher::isEncrypted($value) ? trim($value) : null;
    }

    /** @return list<string> */
    private static function lines(string $value): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[\r\n,]+/', $value) ?: [])));
    }

    /** @return array{0: list<string>, 1: list<string>} */
    private function listDiff(array $old, array $new): array
    {
        return [array_values(array_diff($new, $old)), array_values(array_diff($old, $new))];
    }

    private function listChanges(array $added, array $removed): ?string
    {
        $parts = [];
        if ($added) {
            $parts[] = 'Added: ' . implode(', ', $added);
        }
        if ($removed) {
            $parts[] = 'Removed: ' . implode(', ', $removed);
        }

        return $parts ? implode(' | ', $parts) : null;
    }
}
