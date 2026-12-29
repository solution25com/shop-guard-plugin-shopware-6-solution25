<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication;

use Psr\Log\LoggerInterface;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Network\TrustedNetworkMatcher;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class OAuthLockoutSubscriber implements EventSubscriberInterface
{
    private const CONFIG = 'Solu1Guard25.config.';
    public const THROTTLED_CODE = 'FRAMEWORK__AUTH_THROTTLED';

    public function __construct(
        private readonly LoginAttemptStore $attempts,
        private readonly SystemConfigService $config,
        private readonly TrustedNetworkMatcher $trustedNetworks,
        private readonly LoggerInterface $logger,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['onRequest', 0],
            KernelEvents::RESPONSE => ['onResponse', 0],
        ];
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::IP_BLOCKING)) {
            return;
        }
        if (!$event->isMainRequest() || !$this->protects($event->getRequest())) {
            return;
        }

        $ip = $event->getRequest()->getClientIp();
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        if ($ip === null) {
            $event->setResponse($this->blockedResponse(null, $now));

            return;
        }
        $key = LoginAttemptStore::keyFor($ip);
        if ($this->attempts->isLocked($key, $now)) {
            $event->setResponse($this->blockedResponse($key, $now));
        }
    }

    public function onResponse(ResponseEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::IP_BLOCKING)) {
            return;
        }
        if (!$event->isMainRequest()) {
            return;
        }
        if (!$this->protects($event->getRequest())) {
            $request = $event->getRequest();
            if ($request->isMethod('POST') && $request->attributes->get('_route') === 'api.oauth.token'
                && $request->request->get('grant_type') === 'password') {
                $status = $event->getResponse()->getStatusCode();
                if ($status >= 200 && $status < 300) $this->audit('admin_login.success', $request->getClientIp() ?? 'unknown');
                elseif (in_array($status, [400, 401], true)) $this->audit('admin_login.failure', $request->getClientIp() ?? 'unknown');
            }
            return;
        }

        $ip = $event->getRequest()->getClientIp();
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        if ($ip === null) {
            $event->setResponse($this->blockedResponse(null, $now));
            return;
        }

        $response = $event->getResponse();
        if ($response->getStatusCode() === 429) {
            return;
        }

        $key = LoginAttemptStore::keyFor($ip);
        if ($response->isSuccessful()) {
            if ($this->attempts->isLocked($key, $now)) {
                $event->setResponse($this->blockedResponse($key, $now));
                return;
            }
            $this->attempts->clear($key, $now);
            $this->audit('admin_login.success', $ip);
            return;
        }

        if (in_array($response->getStatusCode(), [400, 401], true)) {
            $threshold = max(1, min(100, $this->config->getInt(self::CONFIG . 'loginThreshold') ?: 3));
            $minutes = max(1, min(1440, $this->config->getInt(self::CONFIG . 'lockMinutes') ?: 30));
            $result = $this->attempts->registerFailure($key, $threshold, $minutes, $now);
            $this->audit('admin_login.failure', $ip);
            if ($result === LoginAttemptStore::LOCKED) {
                $this->audit('admin_login.ip_locked', $ip);
            } elseif ($result === LoginAttemptStore::EXTENDED) {
                $this->audit('admin_login.ip_lock_extended', $ip);
            }
        }
    }

    private function protects(Request $request): bool
    {
        return $request->isMethod('POST')
            && $request->getPathInfo() === '/api/oauth/token'
            && $request->request->get('grant_type') === 'password'
            && $this->config->getBool(self::CONFIG . 'protectLogin')
            && !$this->trustedNetworks->matches(
                $request->getClientIp(),
                $this->trustedNetworks->parseEntries($this->config->getString(self::CONFIG . 'trustedNetworks'))
            );
    }

    private function blockedResponse(?string $key, \DateTimeImmutable $now): JsonResponse
    {
        $seconds = $key === null ? 1 : max(1, $this->attempts->remainingLockSeconds($key, $now));

        return new JsonResponse([
            'error' => 'temporarily_unavailable',
            'errors' => [[
                'code' => self::THROTTLED_CODE,
                'status' => '429',
                'title' => 'Too Many Requests',
                'detail' => sprintf('Auth throttled for %d seconds.', $seconds),
                'meta' => ['parameters' => ['seconds' => $seconds]],
            ]],
        ], 429, ['Cache-Control' => 'no-store', 'Retry-After' => (string) $seconds]);
    }

    private function audit(string $event, string $ip): void
    {
        try {
            $this->logger->info('Solu1Guard25 security event', [
                'event' => $event,
                'client_ip' => $ip,
                'method' => 'password',
            ]);
        } catch (\Throwable) {
        }
    }
}
