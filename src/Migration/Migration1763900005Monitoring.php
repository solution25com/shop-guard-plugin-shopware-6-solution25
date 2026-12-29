<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1763900005Monitoring extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900005;
    }

    public function update(Connection $connection): void
    {
        // One row per recipient. dedup_key is unique: the same alert is never queued twice.
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_notification` (
                `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                `dedup_key` BINARY(32) NOT NULL,
                `audit_id` BIGINT UNSIGNED NULL,
                `type` VARCHAR(64) NOT NULL,
                `severity` VARCHAR(16) NOT NULL,
                `recipient` VARCHAR(255) NOT NULL,
                `subject` VARCHAR(255) NOT NULL,
                `body_text` MEDIUMTEXT NOT NULL,
                `body_html` MEDIUMTEXT NOT NULL,
                `status` VARCHAR(16) NOT NULL,
                `attempts` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
                `next_attempt_at` DATETIME(3) NOT NULL,
                `last_attempt_at` DATETIME(3) NULL,
                `last_error` VARCHAR(500) NULL,
                `created_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uniq.s25_guard25_notification.dedup` (`dedup_key`),
                KEY `idx.s25_guard25_notification.due` (`status`, `next_attempt_at`),
                KEY `idx.s25_guard25_notification.created` (`created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_extension` (
                `name` VARCHAR(255) NOT NULL,
                `type` VARCHAR(16) NOT NULL,
                `label` VARCHAR(255) NULL,
                `version` VARCHAR(64) NULL,
                `active` TINYINT(1) NOT NULL DEFAULT 0,
                `installed` TINYINT(1) NOT NULL DEFAULT 0,
                `installed_at` DATETIME(3) NULL,
                `first_seen_at` DATETIME(3) NOT NULL,
                `last_change_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`type`, `name`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        // observation: observed (lifecycle event), inferred (reconciliation), baseline (initial snapshot).
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_extension_event` (
                `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                `extension_name` VARCHAR(255) NOT NULL,
                `extension_type` VARCHAR(16) NOT NULL,
                `action` VARCHAR(32) NOT NULL,
                `version` VARCHAR(64) NULL,
                `previous_version` VARCHAR(64) NULL,
                `actor` VARCHAR(255) NOT NULL,
                `source` VARCHAR(32) NOT NULL,
                `observation` VARCHAR(16) NOT NULL,
                `occurred_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`id`),
                KEY `idx.s25_guard25_extension_event.time` (`occurred_at`),
                KEY `idx.s25_guard25_extension_event.name` (`extension_name`, `occurred_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_known_ip` (
                `user_id` BINARY(16) NOT NULL,
                `ip_hash` BINARY(32) NOT NULL,
                `first_seen_at` DATETIME(3) NOT NULL,
                `last_seen_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`user_id`, `ip_hash`),
                KEY `idx.s25_guard25_known_ip.seen` (`last_seen_at`),
                CONSTRAINT `fk.s25_guard25_known_ip.user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_state` (
                `state_key` VARCHAR(100) NOT NULL,
                `state_value` JSON NOT NULL,
                `updated_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`state_key`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
