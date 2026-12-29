<?php declare(strict_types=1);

namespace Solu1Guard25\Session;

use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Uuid\Uuid;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final class SessionTrackingSubscriber implements EventSubscriberInterface
{
    private const SINCE = '_s25_guard25_session_since';

    public function __construct(
        private readonly SessionStore $store,
        private readonly SessionService $sessions,
        private readonly LoggerInterface $logger,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['onRequest', 4],
            KernelEvents::RESPONSE => ['onResponse', -6],
        ];
    }

    public function onRequest(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$request->isMethod('POST') || $request->getPathInfo() !== '/api/oauth/token' || !$this->sessions->enabled()) {
            return;
        }
        $request->attributes->set(self::SINCE, (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.v'));
        $refresh = $request->request->get('refresh_token');
        if ($request->request->get('grant_type') !== 'refresh_token' || !is_string($refresh) || $refresh === '' || strlen($refresh) > 8192) {
            return;
        }
        if ($this->store->isRefreshEnded($refresh)) {
            $event->setResponse(new JsonResponse([
                'error' => 'invalid_grant',
                'error_description' => 'The refresh token is invalid.',
                'hint' => 'This session was ended.',
                'message' => 'The refresh token is invalid.',
            ], 401, ['Cache-Control' => 'no-store']));
        }
    }

    public function onResponse(ResponseEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$event->getResponse()->isSuccessful() || $request->attributes->get('_route') !== 'api.oauth.token'
            || !$this->sessions->enabled()) {
            return;
        }
        $payload = json_decode((string) $event->getResponse()->getContent(), true);
        if (!is_array($payload) || !is_string($payload['access_token'] ?? null) || !is_string($payload['refresh_token'] ?? null)) {
            return;
        }
        $userId = self::userOf($payload['access_token']);
        if ($userId === null) {
            return;
        }
        try {
            $this->track($request, $userId, $payload['access_token'], $payload['refresh_token']);
        } catch (\Throwable) {
            $this->logger->error('Administration session tracking failed', ['event' => 'session.tracking_failed']);
        }
    }

    public static function userOf(string $jwt): ?string
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }
        $claims = json_decode((string) base64_decode(strtr($parts[1], '-_', '+/')), true);
        $sub = is_array($claims) ? ($claims['sub'] ?? null) : null;

        return is_string($sub) && Uuid::isValid($sub) ? strtolower($sub) : null;
    }

    private function track(Request $request, string $userId, string $accessToken, string $refreshToken): void
    {
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $since = $request->attributes->get(self::SINCE);
        $tokenId = is_string($since) ? $this->store->refreshTokenIdIssuedSince($userId, $since) : null;
        $old = $request->request->get('refresh_token');
        if ($request->request->get('grant_type') === 'refresh_token' && is_string($old) && $old !== ''
            && $this->store->rotate($old, $refreshToken, $accessToken, $tokenId, $request->getClientIp(), $now)) {
            return;
        }
        $scope = (string) $request->request->get('scope', '');
        $kind = in_array('user-verified', preg_split('/\s+/', $scope) ?: [], true) ? SessionStore::KIND_CONFIRMATION : SessionStore::KIND_SESSION;
        $this->store->start($userId, $kind, $refreshToken, $accessToken, $tokenId, $request->getClientIp(), $request->headers->get('User-Agent'), $now);
    }
}
