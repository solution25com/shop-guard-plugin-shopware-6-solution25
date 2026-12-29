<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Doctrine\DBAL\Connection;
use Solu1Guard25\Firewall\IpBanService;
use Solu1Guard25\Firewall\IpReputationStore;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Monitoring\SecurityState;

final class IpReputationSync
{
    public const STATE_KEY = 'ip_reputation';
    private const INTERVAL_SECONDS = 3600;
    private const MAX_REPORTS = 500;

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly IpReputationStore $store,
        private readonly Entitlements $entitlements,
        private readonly SecurityState $state,
        private readonly Connection $connection,
    ) {
    }

    public function due(): bool
    {
        $state = $this->stateValue();

        return time() - (int) ($state['syncedAt'] ?? 0) >= self::INTERVAL_SECONDS;
    }

    public function sync(): bool
    {
        if (!$this->entitlements->allows(Feature::IP_REPUTATION)) {
            $this->drop();

            return false;
        }
        $state = $this->stateValue();
        $reportedUntil = \is_string($state['reportedUntil'] ?? null) ? $state['reportedUntil'] : gmdate('Y-m-d H:i:s.000', time() - self::INTERVAL_SECONDS);
        [$reports, $latest] = $this->reports($reportedUntil);
        $version = \is_string($state['version'] ?? null) && $this->store->count() > 0 ? $state['version'] : null;

        $response = $this->cloud->call('/v1/ip-reputation', ['version' => $version, 'reports' => $reports], 20, 60);
        if ($response['outcome'] === CloudClient::NOT_IN_PLAN) {
            $this->drop();

            return false;
        }
        $body = $response['body'];
        if ($response['outcome'] !== CloudClient::OK || !\is_string($body['version'] ?? null)) {
            return false;
        }
        $entries = $state['entries'] ?? 0;
        if (($body['unchanged'] ?? false) !== true) {
            $entries = $this->store->replace(\is_array($body['entries'] ?? null) ? array_values($body['entries']) : []);
        }
        $this->state->set(self::STATE_KEY, [
            'version' => mb_substr($body['version'], 0, 128),
            'entries' => (int) $entries,
            'syncedAt' => time(),
            'reportedUntil' => $latest ?? $reportedUntil,
        ]);

        return true;
    }

    /** @return array{0: list<array{ip: string, reason: string, at: string}>, 1: ?string} */
    private function reports(string $since): array
    {
        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT `ip`, `reason`, `area`, `last_lockout_at` FROM `s25_guard25_ip_ban` WHERE `last_lockout_at` > :since ORDER BY `last_lockout_at` ASC LIMIT ' . self::MAX_REPORTS,
                ['since' => $since],
            );
        } catch (\Throwable) {
            return [[], null];
        }
        $reports = [];
        $latest = null;
        foreach ($rows as $row) {
            $latest = (string) $row['last_lockout_at'];
            $ip = self::reportAddress((string) $row['ip']);
            if ($ip === null) {
                continue;
            }
            $reports[] = [
                'ip' => $ip,
                'reason' => match ((string) $row['reason']) {
                    IpBanService::REASON_PROBE => 'probe',
                    IpBanService::REASON_MANUAL => 'manual',
                    default => $row['area'] === 'storefront' ? 'storefront_login' : 'admin_login',
                },
                'at' => (new \DateTimeImmutable((string) $row['last_lockout_at'], new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z'),
            ];
        }

        return [$reports, $latest];
    }

    public static function reportAddress(string $stored): ?string
    {
        [$address, $prefix] = array_pad(explode('/', trim($stored), 2), 2, null);
        if ($prefix !== null && preg_match('/^\d{1,3}$/', $prefix) !== 1) {
            return null;
        }
        if (filter_var($address, \FILTER_VALIDATE_IP, \FILTER_FLAG_NO_PRIV_RANGE | \FILTER_FLAG_NO_RES_RANGE) === false) {
            return null;
        }
        $packed = (string) inet_pton((string) $address);
        if (\strlen($packed) === 4) {
            return $prefix === null || $prefix === '32' ? (string) inet_ntop($packed) : null;
        }
        $bits = $prefix === null ? 64 : (int) $prefix;
        if ($bits < 48 || $bits > 128) {
            return null;
        }
        $network = '';
        foreach (str_split($packed) as $index => $byte) {
            $keep = max(0, min(8, $bits - $index * 8));
            $network .= \chr(\ord($byte) & (0xFF << (8 - $keep)) & 0xFF);
        }

        return inet_ntop($network) . '/' . $bits;
    }

    private function drop(): void
    {
        if ($this->store->count() > 0) {
            $this->store->clear();
        }
        if ($this->stateValue() !== []) {
            $this->state->set(self::STATE_KEY, []);
        }
    }

    /** @return array<string, mixed> */
    private function stateValue(): array
    {
        try {
            $value = $this->state->get(self::STATE_KEY);
        } catch (\Throwable) {
            return [];
        }

        return \is_array($value) ? $value : [];
    }
}
