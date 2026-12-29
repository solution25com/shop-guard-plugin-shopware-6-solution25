<?php declare(strict_types=1);

namespace Solu1Guard25\Monitoring;

use Doctrine\DBAL\Connection;

/** Small key/value store for monitoring state (scan times, tracking start, …). */
final class SecurityState
{
    public function __construct(private readonly Connection $connection)
    {
    }

    public function get(string $key): mixed
    {
        $value = $this->connection->fetchOne('SELECT state_value FROM s25_guard25_state WHERE state_key = :k', ['k' => $key]);

        return is_string($value) ? json_decode($value, true) : null;
    }

    public function set(string $key, mixed $value): void
    {
        $this->connection->executeStatement(
            'INSERT INTO s25_guard25_state (state_key, state_value, updated_at) VALUES (:k, :v, UTC_TIMESTAMP(3))
             ON DUPLICATE KEY UPDATE state_value = VALUES(state_value), updated_at = VALUES(updated_at)',
            ['k' => $key, 'v' => json_encode($value, JSON_THROW_ON_ERROR)]
        );
    }

    /** Stores the value only if the key does not exist yet; returns the effective value. */
    public function setIfMissing(string $key, mixed $value): mixed
    {
        $this->connection->executeStatement(
            'INSERT IGNORE INTO s25_guard25_state (state_key, state_value, updated_at) VALUES (:k, :v, UTC_TIMESTAMP(3))',
            ['k' => $key, 'v' => json_encode($value, JSON_THROW_ON_ERROR)]
        );

        return $this->get($key);
    }
}
