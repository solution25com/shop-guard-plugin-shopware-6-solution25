<?php declare(strict_types=1);

namespace Solu1Guard25\ConfigLock;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Solu1Guard25\Monitoring\SecurityState;
use Solu1Guard25\License\Entitlements;

final class ConfigLockService
{
    public const NAMED_LOCK = 's25_guard25_config';
    public const ENV = 'SOLUTION25_GUARD25_CONFIG_LOCK';
    public const MAX_SECONDS = 86400;
    public const INSTALL_ACTOR = 'install';
    public const OPT_IN_MARKER = 'config_lock.opt_in_seeded';
    private const LOCK_TIMEOUT = 5;

    private int $trustedDepth = 0;
    private bool $holdingWriteLock = false;

    public function __construct(
        private readonly Connection $connection,
        private readonly LoggerInterface $securityLogger,
        private readonly SecurityState $securityState,
        private readonly string $appSecret,
        private readonly ?Entitlements $entitlements = null,
    ) {
    }

    public function enforced(): bool
    {
        return $this->entitlements === null || $this->entitlements->active();
    }

    public function state(): ConfigLockState
    {
        try {
            $row = $this->connection->fetchAssociative('SELECT state, expires_at, changed_at, changed_by, signature, expiry_recorded FROM s25_guard25_config_lock WHERE id = 1');
        } catch (\Throwable) {
            $this->recordOnce('config_lock.state_unavailable', 'Configuration lock state could not be read', 'unavailable');

            return new ConfigLockState(ConfigLockState::LOCKED, 'unavailable');
        }
        $env = self::environmentValue();
        if ($row === false) {
            return new ConfigLockState(ConfigLockState::LOCKED, $env === 'locked' ? 'environment' : 'default');
        }
        $changedAt = (string) $row['changed_at'];
        $changedBy = (string) $row['changed_by'];
        if (!hash_equals($this->sign((string) $row['state'], $row['expires_at'], $changedAt, $changedBy), (string) $row['signature'])) {
            $this->recordOnce('config_lock.state_invalid', 'Configuration lock state failed its integrity check', 'invalid signature');

            return new ConfigLockState(ConfigLockState::LOCKED, 'invalid', null, $changedAt, $changedBy);
        }
        if ($env === 'locked') {
            return new ConfigLockState(ConfigLockState::LOCKED, 'environment', null, $changedAt, $changedBy);
        }
        if ($row['state'] !== ConfigLockState::UNLOCKED) {
            return new ConfigLockState(ConfigLockState::LOCKED, 'database', null, $changedAt, $changedBy);
        }
        $expires = $row['expires_at'] === null ? null : (string) $row['expires_at'];
        if ($expires === null) {
            return new ConfigLockState(ConfigLockState::UNLOCKED, 'database', null, $changedAt, $changedBy);
        }
        if (strtotime($expires . ' UTC') <= time()) {
            if ((int) $row['expiry_recorded'] === 0) {
                $this->recordExpiry($expires);
            }

            return new ConfigLockState(ConfigLockState::LOCKED, 'expired', $expires, $changedAt, $changedBy);
        }

        return new ConfigLockState(ConfigLockState::TEMPORARY, 'database', $expires, $changedAt, $changedBy);
    }

    public function lock(string $actor): ConfigLockState
    {
        $previous = $this->state();
        $this->transition(ConfigLockState::LOCKED, null, $actor);
        $this->securityLogger->notice('Security configuration lock enabled', array_filter([
            'event' => 'config_lock.enabled', 'actor' => $actor, 'source' => 'CLI', 'old_value' => $previous->mode, 'new_value' => 'locked',
            'result' => $previous->mode === ConfigLockState::TEMPORARY ? 'temporary unlock cancelled' : null, 'severity' => 'low',
        ]));

        return $this->state();
    }

    public function unlock(string $actor, ?int $seconds): ConfigLockState
    {
        if ($seconds !== null && ($seconds < 60 || $seconds > self::MAX_SECONDS)) {
            throw new \InvalidArgumentException('Temporary unlock duration must be between 1 minute and 24 hours.');
        }
        $previous = $this->state();
        $expires = $seconds === null ? null : gmdate('Y-m-d H:i:s.000', time() + $seconds);
        $this->transition(ConfigLockState::UNLOCKED, $expires, $actor);
        $this->securityLogger->warning($seconds === null ? 'Security configuration lock disabled' : 'Security configuration temporarily unlocked', array_filter([
            'event' => $seconds === null ? 'config_lock.disabled' : 'config_lock.temporary_unlock', 'actor' => $actor, 'source' => 'CLI',
            'old_value' => $previous->mode, 'new_value' => $seconds === null ? 'unlocked' : 'unlocked until ' . $expires . ' UTC',
            'result' => $seconds === null ? null : self::formatDuration($seconds), 'severity' => 'high',
        ]));

        return $this->state();
    }

    public function runTrusted(callable $callback): mixed
    {
        ++$this->trustedDepth;
        try {
            return $callback();
        } finally {
            --$this->trustedDepth;
        }
    }

    public function isTrusted(): bool
    {
        return $this->trustedDepth > 0;
    }

    public function acquireWriteLock(): ConfigLockState
    {
        if (!$this->holdingWriteLock) {
            try {
                $got = $this->connection->fetchOne('SELECT GET_LOCK(:name, :timeout)', ['name' => self::NAMED_LOCK, 'timeout' => self::LOCK_TIMEOUT]);
            } catch (\Throwable) {
                $got = null;
            }
            if ((string) $got !== '1') {
                return new ConfigLockState(ConfigLockState::LOCKED, 'unavailable');
            }
            $this->holdingWriteLock = true;
        }

        return $this->state();
    }

    public function holdsWriteLock(): bool
    {
        return $this->holdingWriteLock;
    }

    public function releaseWriteLock(): void
    {
        if (!$this->holdingWriteLock) {
            return;
        }
        $this->holdingWriteLock = false;
        try {
            $this->connection->fetchOne('SELECT RELEASE_LOCK(:name)', ['name' => self::NAMED_LOCK]);
        } catch (\Throwable) {
        }
    }

    public static function seedOptIn(Connection $connection, string $appSecret): bool
    {
        if ($appSecret === '') {
            return false;
        }
        $firstSeed = $connection->executeStatement(
            'INSERT IGNORE INTO s25_guard25_state (state_key, state_value, updated_at) VALUES (:k, :v, UTC_TIMESTAMP(3))',
            ['k' => self::OPT_IN_MARKER, 'v' => json_encode(['at' => time()], JSON_THROW_ON_ERROR)]
        ) === 1;
        if (!$firstSeed) {
            return false;
        }
        $now = gmdate('Y-m-d H:i:s.000');

        return $connection->executeStatement(
            'INSERT IGNORE INTO s25_guard25_config_lock (id, state, expires_at, changed_at, changed_by, signature, expiry_recorded)
             VALUES (1, :state, NULL, :now, :actor, :sig, 0)',
            ['state' => ConfigLockState::UNLOCKED, 'now' => $now, 'actor' => self::INSTALL_ACTOR,
                'sig' => self::signature($appSecret, ConfigLockState::UNLOCKED, null, $now, self::INSTALL_ACTOR)]
        ) === 1;
    }

    public static function environmentValue(): ?string
    {
        $value = $_SERVER[self::ENV] ?? $_ENV[self::ENV] ?? getenv(self::ENV);

        return is_string($value) && strtolower(trim($value)) === 'locked' ? 'locked' : null;
    }

    public static function parseDuration(string $value): ?int
    {
        if (!preg_match('/^(\d{1,4})(m|h)$/D', trim($value), $m)) {
            return null;
        }
        $seconds = (int) $m[1] * ($m[2] === 'h' ? 3600 : 60);

        return $seconds >= 60 && $seconds <= self::MAX_SECONDS ? $seconds : null;
    }

    public static function formatDuration(int $seconds): string
    {
        return $seconds % 3600 === 0 ? ($seconds / 3600) . ' hour(s)' : intdiv($seconds, 60) . ' minute(s)';
    }

    public static function cliActor(): string
    {
        $user = function_exists('posix_geteuid') && function_exists('posix_getpwuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? null) : null;

        return 'CLI (system user ' . ($user ?: get_current_user() ?: 'unknown') . ' on ' . (gethostname() ?: 'unknown host') . ')';
    }

    private function transition(string $state, ?string $expires, string $actor): void
    {
        $got = $this->connection->fetchOne('SELECT GET_LOCK(:name, :timeout)', ['name' => self::NAMED_LOCK, 'timeout' => self::LOCK_TIMEOUT]);
        if ((string) $got !== '1') {
            throw new \RuntimeException('Another configuration change is in progress; try again.');
        }
        try {
            $now = gmdate('Y-m-d H:i:s.000');
            $actor = mb_substr($actor, 0, 255);
            $this->connection->executeStatement(
                'INSERT INTO s25_guard25_config_lock (id, state, expires_at, changed_at, changed_by, signature, expiry_recorded)
                 VALUES (1, :state, :expires, :now, :actor, :sig, 0)
                 ON DUPLICATE KEY UPDATE state = VALUES(state), expires_at = VALUES(expires_at), changed_at = VALUES(changed_at),
                 changed_by = VALUES(changed_by), signature = VALUES(signature), expiry_recorded = 0',
                ['state' => $state, 'expires' => $expires, 'now' => $now, 'actor' => $actor, 'sig' => $this->sign($state, $expires, $now, $actor)]
            );
        } finally {
            $this->connection->fetchOne('SELECT RELEASE_LOCK(:name)', ['name' => self::NAMED_LOCK]);
        }
    }

    private function sign(string $state, mixed $expires, string $changedAt, string $changedBy): string
    {
        return self::signature($this->appSecret, $state, $expires, $changedAt, $changedBy);
    }

    private static function signature(string $appSecret, string $state, mixed $expires, string $changedAt, string $changedBy): string
    {
        $key = hash_hmac('sha256', 'solution25-security-config-lock-v1', $appSecret, true);
        $normalize = static fn (mixed $date): string => $date === null ? '' : substr((string) $date, 0, 19);

        return hash_hmac('sha256', implode('|', ['v1', $state, $normalize($expires), $normalize($changedAt), $changedBy]), $key, true);
    }

    private function recordExpiry(string $expires): void
    {
        $won = $this->connection->executeStatement('UPDATE s25_guard25_config_lock SET expiry_recorded = 1 WHERE id = 1 AND expiry_recorded = 0');
        if ($won === 1) {
            $this->securityLogger->notice('Temporary configuration unlock expired', [
                'event' => 'config_lock.expired', 'source' => 'system', 'result' => 'locked again at ' . $expires . ' UTC', 'severity' => 'low',
            ]);
        }
    }

    private function recordOnce(string $event, string $message, string $result): void
    {
        try {
            $last = $this->securityState->get($event);
            if (is_array($last) && ($last['at'] ?? 0) > time() - 3600) {
                return;
            }
            $this->securityState->set($event, ['at' => time()]);
            $this->securityLogger->critical($message, ['event' => $event, 'result' => $result, 'severity' => 'critical']);
        } catch (\Throwable) {
        }
    }
}
