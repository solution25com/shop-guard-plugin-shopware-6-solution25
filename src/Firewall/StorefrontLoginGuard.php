<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Doctrine\DBAL\Connection;
use Solu1Guard25\Authentication\LoginAttemptStore;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Counts failed customer logins (storefront and Store API) per address and bans the address when it crosses
 * the threshold. Customers' passwords and the Administration lockout are not touched.
 */
final class StorefrontLoginGuard
{
    public function __construct(
        private readonly Connection $connection,
        private readonly FirewallSettings $settings,
        private readonly IpBanService $bans,
        private readonly RequestStack $requests,
    ) {
    }

    public function registerFailure(string $identifier): void
    {
        $request = $this->requests->getMainRequest();
        $ip = $request?->getClientIp();
        if ($request === null || $ip === null || !$this->settings->storefrontProtectionEnabled() || $this->settings->isExempt($ip)) {
            return;
        }

        $ipKey = LoginAttemptStore::keyFor($ip);
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $this->connection->insert('s25_guard25_storefront_failure', [
            'ip' => $ipKey, 'identifier' => mb_substr($identifier, 0, 255), 'created_at' => $now->format('Y-m-d H:i:s.v'),
        ]);

        // Only failures after the previous ban count, so an expired ban starts from a clean slate. Strictly
        // after: the failure that triggered the last ban can share its millisecond timestamp.
        $since = $now->modify(\sprintf('-%d minutes', $this->settings->storefrontWindowMinutes()));
        $lastLockout = $this->bans->lastLockoutAt($ipKey);
        if ($lastLockout !== null && $lastLockout > $since) {
            $since = $lastLockout;
        }
        $failures = (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM `s25_guard25_storefront_failure` WHERE `ip` = :ip AND `created_at` > :since',
            ['ip' => $ipKey, 'since' => $since->format('Y-m-d H:i:s.v')]
        );

        if ($failures >= $this->settings->storefrontThreshold()) {
            $this->bans->lockout($ipKey, IpBanService::REASON_BRUTE_FORCE, IpBanService::SCOPE_LOGIN, 'storefront', $identifier);
            $request->attributes->set(BannedIpSubscriber::LOCKED_OUT_ATTRIBUTE, true);
        }
    }
}
