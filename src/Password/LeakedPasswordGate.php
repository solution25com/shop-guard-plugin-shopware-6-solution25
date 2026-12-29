<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Solu1Guard25\Authentication\TwoFactor\AdminApiTwoFactorGate;
use Shopware\Core\PlatformRequest;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * Restricts every Admin API request of an Administration user whose password is known to be leaked (403
 * "password_change_required") until a new password is set. Runs after the 2FA gate: a request it already denied
 * is left alone, so the second factor always comes first and the new password can only be set by a verified
 * session. Integrations and personal access keys carry no user id and are not affected.
 */
final class LeakedPasswordGate implements EventSubscriberInterface
{
    public const REASON = 'password_change_required';

    /** Status, the password change itself, the 2FA self-service and logout stay reachable. */
    private const EXEMPT_PATHS = [
        '/api/_action/s25-guard25/password/leaked',
        '/api/_action/s25-guard25/password/replace-leaked',
        '/api/_action/s25-guard25/2fa/enroll',
        '/api/_action/s25-guard25/2fa/confirm',
        '/api/_action/s25-guard25/2fa/verify',
        '/api/_action/s25-guard25/2fa/status',
        '/api/_action/s25-guard25/2fa/transfer',
        '/api/_action/user/logout',
    ];

    public function __construct(
        private readonly PasswordCheckStore $store,
        private readonly LeakedPasswordSettings $settings,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        // After AdminApiTwoFactorGate (-3).
        return [KernelEvents::CONTROLLER => ['gate', -4]];
    }

    public function gate(ControllerEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::LEAKED_PASSWORDS)) {
            return;
        }
        $request = $event->getRequest();
        if (!$event->isMainRequest()
            || $request->attributes->get(AdminApiTwoFactorGate::DENIED_ATTRIBUTE) !== null
            || !$request->attributes->get('auth_required', true)
            || $request->getPathInfo() === '/api/oauth/token'
            || \in_array($request->getPathInfo(), self::EXEMPT_PATHS, true)
            || !$this->settings->enabled()
        ) {
            return;
        }

        $userId = $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_USER_ID);
        if (\is_string($userId) && $this->store->adminBreach($userId) !== null) {
            $event->setController(static fn () => new JsonResponse(['error' => self::REASON], 403, ['Cache-Control' => 'no-store']));
        }
    }
}
