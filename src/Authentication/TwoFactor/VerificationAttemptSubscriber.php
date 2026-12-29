<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication\TwoFactor;

use Shopware\Core\PlatformRequest;
use Solu1Guard25\Authentication\LoginAttemptStore;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final class VerificationAttemptSubscriber implements EventSubscriberInterface
{
    private const ROUTES = [
        'api.action.s25_guard25.2fa.confirm',
        'api.action.s25_guard25.2fa.verify',
        'api.action.s25_guard25.2fa.recovery_codes',
        'api.action.s25_guard25.2fa.disable',
        'api.action.s25_guard25.2fa.reset',
        'api.action.s25_guard25.license_activate',
        'api.action.s25_guard25.license_deactivate',
    ];

    public function __construct(private readonly LoginAttemptStore $attempts)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::CONTROLLER => ['limit', -4], KernelEvents::RESPONSE => 'resetOnSuccess'];
    }

    public function limit(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$request->isMethod('POST') || !in_array($request->attributes->get('_route'), self::ROUTES, true)) {
            return;
        }
        $userId = $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_USER_ID);
        if (!is_string($userId)) {
            throw new \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException();
        }
        $key = self::budgetKey((string) $request->attributes->get('_route'), $userId);
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        if ($this->attempts->isLocked($key, $now) || $this->attempts->fail($key, 6, 5, $now)) {
            $event->setController(static fn () => new JsonResponse(['error' => 'temporarily_unavailable'], 429, ['Cache-Control' => 'no-store']));
        }
    }

    public function resetOnSuccess(ResponseEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$event->getResponse()->isSuccessful() || !$request->isMethod('POST')
            || !in_array($request->attributes->get('_route'), self::ROUTES, true)) return;
        $userId = $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_USER_ID);
        if (is_string($userId)) $this->attempts->clear(self::budgetKey((string) $request->attributes->get('_route'), $userId), new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
    }

    private static function budgetKey(string $route, string $userId): string
    {
        return (str_starts_with($route, 'api.action.s25_guard25.license_') ? 'license:' : '2fa:') . $userId;
    }
}
