<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Psr\Log\LoggerInterface;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final class IpReputationSubscriber implements EventSubscriberInterface
{
    private const CUSTOMER_LOGIN_ROUTES = ['frontend.account.login', 'store-api.account.login'];
    private const LOG_EVERY_SECONDS = 3600;

    public function __construct(
        private readonly IpReputationStore $store,
        private readonly FirewallSettings $settings,
        private readonly Entitlements $entitlements,
        private readonly LoggerInterface $securityLogger,
        private readonly CacheInterface $cache,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => ['onRequest', 30]];
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        $request = $event->getRequest();
        $area = self::loginArea($request);
        $ip = $request->getClientIp();
        if ($area === null || $ip === null || !$this->entitlements->allows(Feature::IP_REPUTATION)) {
            return;
        }
        if ($this->settings->isExempt($ip) || !$this->store->isListed($ip)) {
            return;
        }
        $this->audit($ip, $area);
        $event->setResponse(BannedIpSubscriber::blockedResponse($request));
    }

    public static function loginArea(Request $request): ?string
    {
        if (!$request->isMethod('POST')) {
            return null;
        }
        if ($request->getPathInfo() === '/api/oauth/token') {
            return $request->request->get('grant_type') === 'password' ? 'admin_login' : null;
        }

        return \in_array($request->attributes->get('_route'), self::CUSTOMER_LOGIN_ROUTES, true) ? 'storefront_login' : null;
    }

    private function audit(string $ip, string $area): void
    {
        try {
            $this->cache->get('s25_guard25_reputation_' . hash('sha256', $ip . '|' . $area), function (ItemInterface $item) use ($ip, $area): int {
                $item->expiresAfter(self::LOG_EVERY_SECONDS);
                $this->securityLogger->warning('Login from an address on the IP reputation list refused', [
                    'event' => 'firewall.reputation_blocked',
                    'client_ip' => $ip,
                    'source' => $area,
                    'severity' => 'medium',
                ]);

                return time();
            });
        } catch (\Throwable) {
        }
    }
}
