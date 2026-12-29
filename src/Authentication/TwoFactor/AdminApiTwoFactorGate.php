<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication\TwoFactor;

use Shopware\Core\Framework\Api\Util\AccessKeyHelper;
use Shopware\Core\PlatformRequest;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Session\SessionStore;

/**
 * Server-side 2FA boundary for every authenticated Admin API request whose
 * token carries a user identity (password, refresh and SSO tokens).
 * Runs directly after Shopware's bearer authentication.
 *
 * Personal access-key (SWUA) tokens carry the access key, not the user id, in
 * their "sub" claim (SymfonyBearerTokenValidator), so they never reach this
 * gate; PersonalCredentialSubscriber applies the 2FA policy to them.
 */
final class AdminApiTwoFactorGate implements EventSubscriberInterface
{
    public const SENSITIVE_MAX_AGE = 300;

    /** Set on requests this gate denied (value: the reason). */
    public const DENIED_ATTRIBUTE = '_s25_guard25_two_factor_denied';

    private const EXEMPT_PATHS = [
        '/api/_action/s25-guard25/2fa/enroll',
        '/api/_action/s25-guard25/2fa/confirm',
        '/api/_action/s25-guard25/2fa/verify',
        '/api/_action/s25-guard25/2fa/status',
        '/api/_action/s25-guard25/2fa/transfer',
        // Core logout only revokes the user's own tokens; a restricted user must be able to leave.
        '/api/_action/user/logout',
    ];

    private const SENSITIVE_ENTITIES = ['user', 'acl_role', 'user_access_key', 'acl_user_role', 'integration', 'integration_role', 'system_config'];

    public function __construct(
        private readonly TwoFactorStore $store,
        private readonly SystemConfigService $config,
        private readonly Entitlements $entitlements,
        private readonly ?SessionStore $sessions = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::CONTROLLER => ['gate', -3]];
    }

    public function gate(ControllerEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::TWO_FACTOR)) {
            return;
        }
        $request = $event->getRequest();
        if ($this->endedSession($event)) {
            return;
        }
        $mode = $this->config->getString('Solu1Guard25.config.twoFactorMode');
        if ($mode === '' || $mode === 'disabled') {
            return;
        }
        if (!$event->isMainRequest()
            || !$request->attributes->get('auth_required', true)
            || $request->getPathInfo() === '/api/oauth/token'
            || in_array($request->getPathInfo(), self::EXEMPT_PATHS, true)
        ) {
            return;
        }

        $userId = $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_USER_ID);
        if (!is_string($userId)) {
            return;
        }

        $clientId = (string) $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_CLIENT_ID, '');
        $origin = null;
        if ($clientId !== 'administration') {
            try {
                $origin = AccessKeyHelper::getOrigin($clientId);
            } catch (\Shopware\Core\Framework\Api\ApiException) {
            }
        }
        if ($origin === 'integration') {
            return;
        }

        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        if (!$this->store->isEnabled($userId)) {
            if ($mode === 'optional' || ($mode === 'required_admins' && !$this->store->isAdministrator($userId))) {
                return;
            }
            if ($this->store->isWithinGracePeriod($userId, $this->config->getInt('Solu1Guard25.config.enrollmentGraceDays'), $now)) {
                return;
            }
            $this->deny($event, 'two_factor_enrollment_required');

            return;
        }

        $token = $this->bearer($request);
        if ($token === null || !$this->store->isTokenVerified($token, $userId, $now)) {
            $this->deny($event, 'two_factor_verification_required');

            return;
        }

        if ($this->config->getBool('Solu1Guard25.config.sensitiveActions')
            && $this->isSensitive($request)
            && !$this->store->isTokenVerified($token, $userId, $now, self::SENSITIVE_MAX_AGE)
        ) {
            $this->deny($event, 'two_factor_reauthentication_required');
        }
    }

    public function isSensitive(Request $request): bool
    {
        if ($request->isMethodSafe()) {
            return false;
        }
        $path = $request->getPathInfo();
        if (preg_match('#^/api/(user|user-access-key|acl-role|acl-user-role|integration)(/|$)|^/api/_action/user/|^/api/_info/me$|^/api/_action/s25-guard25/(lock|notifications/test|configuration$|firewall/|scan/accept-file-changes|scan/issue/[0-9a-f]{32}/accept)#', $path) === 1) {
            return true;
        }
        if (str_starts_with($path, '/api/_action/system-config') || str_starts_with($path, '/api/system-config')) {
            // Decoded payload (JSON escapes resolved by Shopware's JSON transformer), keys and values.
            return self::mentionsSecuritySetting($request->request->all()) || str_contains((string) $request->getContent(), 'Solu1Guard25');
        }
        if ($path === '/api/_action/sync') {
            foreach ($request->request->all() as $operation) {
                if (is_array($operation) && in_array($operation['entity'] ?? null, self::SENSITIVE_ENTITIES, true)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function mentionsSecuritySetting(array $data): bool
    {
        foreach ($data as $key => $value) {
            if ((is_string($key) && str_contains($key, 'Solu1Guard25.config.'))
                || (is_string($value) && str_contains($value, 'Solu1Guard25.config.'))
                || (is_array($value) && self::mentionsSecuritySetting($value))) {
                return true;
            }
        }

        return false;
    }

    private function endedSession(ControllerEvent $event): bool
    {
        $request = $event->getRequest();
        if ($this->sessions === null || !$event->isMainRequest() || !$request->attributes->get('auth_required', true)
            || !is_string($request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_USER_ID))
            || $request->getPathInfo() === '/api/_action/user/logout') {
            return false;
        }
        $token = $this->bearer($request);
        if ($token === null || !$this->sessions->isAccessRevoked($token)) {
            return false;
        }
        $request->attributes->set(self::DENIED_ATTRIBUTE, 'session_ended');
        $event->setController(static fn () => new JsonResponse(['error' => 'session_ended'], 401, ['Cache-Control' => 'no-store']));

        return true;
    }

    private function bearer(Request $request): ?string
    {
        return preg_match('/^Bearer\s+(\S+)$/i', (string) $request->headers->get('Authorization', ''), $m) ? $m[1] : null;
    }

    private function deny(ControllerEvent $event, string $reason): void
    {
        // Later gates (e.g. the leaked-password gate) leave a request alone once the second factor is missing.
        $event->getRequest()->attributes->set(self::DENIED_ATTRIBUTE, $reason);
        $event->setController(static fn () => new JsonResponse(['error' => $reason], 403, ['Cache-Control' => 'no-store']));
    }
}
