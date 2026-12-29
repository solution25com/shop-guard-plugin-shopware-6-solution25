<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Psr\Log\LoggerInterface;
use Solu1Guard25\Authentication\LoginAttemptStore;
use Shopware\Core\Framework\Uuid\Uuid;

final class IpBanService
{
    public const REASON_BRUTE_FORCE = 'brute_force';
    public const REASON_PROBE = 'probe';
    public const REASON_MANUAL = 'manual';

    /** Storefront login and account pages only: an address can be shared by innocent shoppers. */
    public const SCOPE_LOGIN = 'login';
    /** Every page and API, including the Administration (attack probes and manual bans). */
    public const SCOPE_SITE = 'site';

    public function __construct(
        private readonly Connection $connection,
        private readonly FirewallSettings $settings,
        private readonly LoggerInterface $securityLogger,
    ) {
    }

    /**
     * @param bool $siteWideOnly only count bans that block the whole shop
     */
    public function isBanned(string $ip, bool $siteWideOnly = false): bool
    {
        return $this->connection->fetchOne(
            'SELECT 1 FROM `s25_guard25_ip_ban` WHERE `ip` = :ip AND (`expires_at` IS NULL OR `expires_at` > :now)'
            . ($siteWideOnly ? ' AND `scope` = :site' : ''),
            ['ip' => LoginAttemptStore::keyFor($ip), 'now' => self::format(self::now()), 'site' => self::SCOPE_SITE]
        ) !== false;
    }

    public function lastLockoutAt(string $ipKey): ?\DateTimeImmutable
    {
        $value = $this->connection->fetchOne('SELECT `last_lockout_at` FROM `s25_guard25_ip_ban` WHERE `ip` = :ip', ['ip' => $ipKey]);

        return \is_string($value) ? self::parse($value) : null;
    }

    /**
     * An address crossed the storefront failure threshold or sent an attack probe: applies the escalation
     * (first ban, longer repeat bans within the escalation window, permanent from a configured number).
     *
     * @return bool true when a new ban was created (false when one was already active)
     */
    public function lockout(string $ipKey, string $reason, string $scope, string $area, string $detail): bool
    {
        $now = self::now();
        $existing = $this->findByKey($ipKey);
        // A parallel request may have banned the address already; do not escalate twice.
        if ($existing !== null && self::isActive($existing, $now)) {
            return false;
        }

        $isRepeat = $existing !== null && self::parse($existing['last_lockout_at']) >= $now->modify(\sprintf('-%d days', $this->settings->escalationDays()));
        $number = $isRepeat ? (int) $existing['lockout_count'] + 1 : 1;
        $expires = $this->expiryFor($number, $now);

        $stored = $this->upsert($existing, [
            'ip' => $ipKey, 'reason' => $reason, 'area' => $area, 'scope' => $scope, 'lockout_count' => $number,
            'last_lockout_at' => self::format($now), 'expires_at' => $expires !== null ? self::format($expires) : null,
            'note' => mb_substr($detail, 0, 255),
        ], $now);
        if (!$stored) {
            return false;
        }

        $this->securityLogger->warning('IP address banned', [
            'event' => $reason === self::REASON_PROBE ? 'firewall.probe_banned' : 'storefront_login.ip_locked',
            'client_ip' => $ipKey, 'count' => $number, 'result' => $expires !== null ? 'until ' . self::format($expires) . ' UTC' : 'permanent',
            ...($reason === self::REASON_PROBE ? ['path' => $detail] : ['target' => $detail]),
        ]);

        return true;
    }

    /**
     * Manual ban from the Security Center or CLI; blocks the whole shop. Returns false when the address is
     * exempt (trusted network or private address).
     */
    public function ban(string $ip, ?int $hours, ?string $note, string $actor): bool
    {
        if ($this->settings->isExempt($ip)) {
            return false;
        }

        $now = self::now();
        $ipKey = LoginAttemptStore::keyFor($ip);
        $existing = $this->findByKey($ipKey);
        $this->upsert($existing, [
            'ip' => $ipKey, 'reason' => self::REASON_MANUAL, 'area' => null, 'scope' => self::SCOPE_SITE,
            'lockout_count' => $existing !== null ? (int) $existing['lockout_count'] : 1, 'last_lockout_at' => self::format($now),
            'expires_at' => $hours !== null ? self::format($now->modify(\sprintf('+%d hours', $hours))) : null,
            'note' => $note !== null ? mb_substr($note, 0, 255) : null,
        ], $now);

        $this->securityLogger->notice('IP address banned manually', [
            'event' => 'firewall.ip_banned', 'client_ip' => $ipKey, 'actor' => $actor,
            'result' => $hours !== null ? $hours . ' hours' : 'permanent',
        ]);

        return true;
    }

    /**
     * Removes the ban and the recorded storefront failures (otherwise the next typo bans the address again).
     */
    public function unban(string $ip, string $actor): bool
    {
        $ipKey = LoginAttemptStore::normalizeKey($ip) ?? $ip;
        $this->connection->executeStatement('DELETE FROM `s25_guard25_storefront_failure` WHERE `ip` = :ip', ['ip' => $ipKey]);
        $removed = $this->connection->executeStatement('DELETE FROM `s25_guard25_ip_ban` WHERE `ip` = :ip', ['ip' => $ipKey]) > 0;
        if ($removed) {
            $this->securityLogger->notice('IP address unbanned', ['event' => 'firewall.ip_unbanned', 'client_ip' => $ipKey, 'actor' => $actor]);
        }

        return $removed;
    }

    /**
     * @return list<array{id: string, ip: string, reason: string, area: ?string, scope: string, lockoutCount: int, lastLockoutAt: string, expiresAt: ?string, note: ?string, active: bool}>
     */
    public function listBans(int $limit = 500): array
    {
        $now = self::now();

        return array_map(static fn (array $row): array => [
            'id' => Uuid::fromBytesToHex($row['id']), 'ip' => $row['ip'], 'reason' => $row['reason'], 'area' => $row['area'],
            'scope' => $row['scope'], 'lockoutCount' => (int) $row['lockout_count'], 'lastLockoutAt' => $row['last_lockout_at'],
            'expiresAt' => $row['expires_at'], 'note' => $row['note'], 'active' => self::isActive($row, $now),
        ], $this->connection->fetchAllAssociative(
            'SELECT * FROM `s25_guard25_ip_ban` ORDER BY `last_lockout_at` DESC LIMIT ' . max(1, min($limit, 5000))
        ));
    }

    /**
     * @return list<array{ip: string, identifier: ?string, createdAt: string}>
     */
    public function listFailures(int $limit = 500): array
    {
        return array_map(static fn (array $row): array => ['ip' => $row['ip'], 'identifier' => $row['identifier'], 'createdAt' => $row['created_at']],
            $this->connection->fetchAllAssociative(
                'SELECT `ip`, `identifier`, `created_at` FROM `s25_guard25_storefront_failure` ORDER BY `id` DESC LIMIT ' . max(1, min($limit, 5000))
            ));
    }

    /**
     * Storefront failures past the IP retention, and expired bans once they can no longer escalate.
     *
     * @return array{failures: int, bans: int}
     */
    public function purge(int $ipRetentionDays): array
    {
        $now = self::now();

        return [
            'failures' => (int) $this->connection->executeStatement(
                'DELETE FROM `s25_guard25_storefront_failure` WHERE `created_at` < :before LIMIT 10000',
                ['before' => self::format($now->modify(\sprintf('-%d days', $ipRetentionDays)))]
            ),
            'bans' => (int) $this->connection->executeStatement(
                'DELETE FROM `s25_guard25_ip_ban` WHERE `expires_at` IS NOT NULL AND `expires_at` < :before LIMIT 10000',
                ['before' => self::format($now->modify(\sprintf('-%d days', $this->settings->escalationDays())))]
            ),
        ];
    }

    private function expiryFor(int $lockoutNumber, \DateTimeImmutable $now): ?\DateTimeImmutable
    {
        $permanentAfter = $this->settings->permanentAfter();
        if ($permanentAfter > 0 && $lockoutNumber >= $permanentAfter) {
            return null;
        }

        return $now->modify(\sprintf('+%d hours', $lockoutNumber === 1 ? $this->settings->firstBanHours() : $this->settings->repeatBanHours()));
    }

    /**
     * @param BanRow|null $existing
     * @param array<string, string|int|null> $values
     */
    private function upsert(?array $existing, array $values, \DateTimeImmutable $now): bool
    {
        if ($existing !== null) {
            $this->connection->update('s25_guard25_ip_ban', $values + ['updated_at' => self::format($now)], ['id' => $existing['id']]);

            return true;
        }

        try {
            $this->connection->insert('s25_guard25_ip_ban', $values + ['id' => Uuid::randomBytes(), 'created_at' => self::format($now)]);
        } catch (UniqueConstraintViolationException) {
            return false; // a parallel request banned the same address first
        }

        return true;
    }

    /**
     * @return BanRow|null
     */
    private function findByKey(string $ipKey): ?array
    {
        /** @var BanRow|false $row */
        $row = $this->connection->fetchAssociative('SELECT * FROM `s25_guard25_ip_ban` WHERE `ip` = :ip', ['ip' => $ipKey]);

        return $row === false ? null : $row;
    }

    /**
     * @param array{expires_at: ?string} $ban
     */
    private static function isActive(array $ban, \DateTimeImmutable $now): bool
    {
        return $ban['expires_at'] === null || self::parse($ban['expires_at']) > $now;
    }

    private static function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }

    private static function parse(string $value): \DateTimeImmutable
    {
        return new \DateTimeImmutable($value, new \DateTimeZone('UTC'));
    }

    private static function format(\DateTimeImmutable $date): string
    {
        return $date->format('Y-m-d H:i:s.v');
    }
}
