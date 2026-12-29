<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication\TwoFactor;

use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Shopware rotates Administration access tokens every few minutes. When the
 * presented refresh token belongs to a verified 2FA session, the session moves
 * to the rotated refresh token and the new access token inherits its trust.
 * Without a verified session, the new token stays unverified and the gate
 * keeps blocking it.
 */
final class SessionContinuitySubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly TwoFactorStore $store,
        private readonly LoggerInterface $logger,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::RESPONSE => ['onResponse', -5]];
    }

    public function onResponse(ResponseEvent $event): void
    {
        $request = $event->getRequest();
        $response = $event->getResponse();
        if (!$event->isMainRequest()
            || !$response->isSuccessful()
            || $request->attributes->get('_route') !== 'api.oauth.token'
            || $request->request->get('grant_type') !== 'refresh_token'
        ) {
            return;
        }

        $old = $request->request->get('refresh_token');
        $payload = json_decode((string) $response->getContent(), true);
        if (!is_string($old) || !is_array($payload)
            || !is_string($payload['access_token'] ?? null) || !is_string($payload['refresh_token'] ?? null)) {
            return;
        }

        try {
            $this->store->rotateSession($old, $payload['refresh_token'], $payload['access_token'], new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
        } catch (\Throwable $e) {
            // Fail closed: the new token simply remains unverified.
            $this->logger->error('Two-factor session rotation failed', ['event' => 'two_factor.session_rotation_failed']);
        }
    }
}
