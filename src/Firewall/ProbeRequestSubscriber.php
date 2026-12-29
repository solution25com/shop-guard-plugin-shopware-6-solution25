<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Solu1Guard25\Authentication\LoginAttemptStore;
use Solu1Guard25\Scanner\SelfCheckToken;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class ProbeRequestSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly IpBanService $bans,
        private readonly FirewallSettings $settings,
        private readonly SelfCheckToken $selfCheckToken,
        private readonly Entitlements $entitlements,
        private readonly ProbePatterns $patterns,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => ['onRequest', 40]];
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::FIREWALL)) {
            return;
        }
        if (!$event->isMainRequest() || !$this->settings->probeBlockingEnabled()) {
            return;
        }

        $request = $event->getRequest();
        $probe = $this->patterns->match($request->getPathInfo(), (string) $request->headers->get('User-Agent', ''));
        if ($probe === null || $this->selfCheckToken->isValid($request)) {
            return;
        }

        $ip = $request->getClientIp();
        if ($ip === null || $this->settings->isExempt($ip)) {
            return;
        }

        if (!$this->bans->isBanned($ip, siteWideOnly: true)) {
            $this->bans->lockout(LoginAttemptStore::keyFor($ip), IpBanService::REASON_PROBE, IpBanService::SCOPE_SITE, 'probe',
                mb_substr($probe . ': ' . $request->getPathInfo(), 0, 255));
        }

        $event->setResponse(BannedIpSubscriber::blockedResponse($request));
    }
}
