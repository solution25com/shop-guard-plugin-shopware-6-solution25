<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication;

use Doctrine\DBAL\Connection;

/** Row-locked state shared across PHP workers. All timestamps are UTC. */
final class LoginAttemptStore
{
    public function __construct(private readonly Connection $connection)
    {
    }

    public function isLocked(string $ip, \DateTimeImmutable $now): bool
    {
        $until = $this->connection->fetchOne(
            'SELECT locked_until FROM s25_guard25_login_attempt WHERE ip = :ip',
            ['ip' => $ip]
        );

        return is_string($until) && $until > $now->format('Y-m-d H:i:s.v');
    }

    public function remainingLockSeconds(string $ip, \DateTimeImmutable $now): int
    {
        $until = $this->connection->fetchOne(
            'SELECT locked_until FROM s25_guard25_login_attempt WHERE ip = :ip',
            ['ip' => $ip]
        );
        if (!is_string($until) || $until === '') {
            return 0;
        }
        $end = \DateTimeImmutable::createFromFormat('Y-m-d H:i:s.v', $until, new \DateTimeZone('UTC'))
            ?: \DateTimeImmutable::createFromFormat('Y-m-d H:i:s', substr($until, 0, 19), new \DateTimeZone('UTC'));
        if ($end === false) {
            return 0;
        }

        return max(0, (int) ceil(((float) $end->format('U.v')) - ((float) $now->format('U.v'))));
    }

    public function clear(string $ip, \DateTimeImmutable $now): void
    {
        $this->connection->executeStatement(
            'DELETE FROM s25_guard25_login_attempt WHERE ip = :ip AND (locked_until IS NULL OR locked_until <= :now)',
            ['ip' => $ip, 'now' => $now->format('Y-m-d H:i:s.v')]
        );
    }

    /**
     * Lock key for a client address. IPv6 clients usually control a whole /64,
     * so counting per address would let them rotate addresses and never be
     * locked. IPv4 (including IPv4-mapped IPv6) is counted per address.
     */
    public static function keyFor(string $ip): string
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return $ip;
        }
        if (strlen($packed) === 16) {
            if (str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
                return (string) inet_ntop(substr($packed, 12));
            }

            return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
        }

        return (string) inet_ntop($packed);
    }

    /** Accepts an address or an IPv6 /64 key as listed by activeLocks(). */
    public static function normalizeKey(string $input): ?string
    {
        if (filter_var($input, FILTER_VALIDATE_IP) !== false) {
            return self::keyFor($input);
        }
        if (str_ends_with($input, '/64')) {
            $address = substr($input, 0, -3);
            if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && self::keyFor($address) === $input) {
                return $input;
            }
        }

        return null;
    }

    public const COUNTED = 'counted';
    public const LOCKED = 'locked';
    public const EXTENDED = 'extended';
    public const ACTIVE = 'active';

    /** True when the key is locked after this failure. */
    public function fail(string $ip, int $threshold, int $lockMinutes, \DateTimeImmutable $now): bool
    {
        return $this->registerFailure($ip, $threshold, $lockMinutes, $now) !== self::COUNTED;
    }

    /**
     * Counts one failure under an exclusive row lock, so concurrent workers can
     * never lose an increment. Returns COUNTED, LOCKED (first lock), EXTENDED
     * (a failure after an earlier lock expired) or ACTIVE (already locked).
     */
    public function registerFailure(string $ip, int $threshold, int $lockMinutes, \DateTimeImmutable $now): string
    {
        return $this->connection->transactional(function (Connection $connection) use ($ip, $threshold, $lockMinutes, $now): string {
            $time = $now->format('Y-m-d H:i:s.v');
            // Upsert first so that every worker takes an exclusive lock right away;
            // INSERT IGNORE + SELECT FOR UPDATE deadlocks under parallel load.
            $connection->executeStatement(
                'INSERT INTO s25_guard25_login_attempt (ip, failures, last_attempt_at) VALUES (:ip, 0, :time) ON DUPLICATE KEY UPDATE ip = VALUES(ip)',
                ['ip' => $ip, 'time' => $time]
            );
            $row = $connection->fetchAssociative(
                'SELECT failures, last_attempt_at, locked_until FROM s25_guard25_login_attempt WHERE ip = :ip FOR UPDATE',
                ['ip' => $ip]
            );
            if ($row === false) {
                throw new \RuntimeException('Login attempt row unavailable');
            }

            if (is_string($row['locked_until']) && $row['locked_until'] > $time) {
                return self::ACTIVE;
            }

            $stale = $row['last_attempt_at'] < $now->modify('-24 hours')->format('Y-m-d H:i:s.v');
            $failures = ($stale ? 0 : (int) $row['failures']) + 1;
            $duration = LockoutDuration::minutes($failures, $threshold, $lockMinutes);
            $connection->update('s25_guard25_login_attempt', [
                'failures' => $failures,
                'last_attempt_at' => $time,
                'locked_until' => $duration > 0 ? $now->modify('+' . $duration . ' minutes')->format('Y-m-d H:i:s.v') : null,
            ], ['ip' => $ip]);

            if ($duration === 0) {
                return self::COUNTED;
            }

            return $failures > $threshold ? self::EXTENDED : self::LOCKED;
        });
    }

    /** @return list<array{ip: string, failures: int, last_attempt_at: string, locked_until: string}> */
    public function activeLocks(\DateTimeImmutable $now, int $limit = 200): array
    {
        $rows = $this->connection->fetchAllAssociative(
            "SELECT ip, failures, last_attempt_at, locked_until FROM s25_guard25_login_attempt
             WHERE locked_until > :now AND ip NOT LIKE '2fa:%' ORDER BY locked_until DESC LIMIT " . max(1, min(500, $limit)),
            ['now' => $now->format('Y-m-d H:i:s.v')]
        );

        return array_map(static fn (array $r) => ['ip' => (string) $r['ip'], 'failures' => (int) $r['failures'],
            'last_attempt_at' => (string) $r['last_attempt_at'], 'locked_until' => (string) $r['locked_until']], $rows);
    }

    /** Removes the lock and the failure history of one address. */
    public function unlock(string $ip): bool
    {
        return $this->connection->delete('s25_guard25_login_attempt', ['ip' => $ip]) > 0;
    }
}
