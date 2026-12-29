<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1763900010Scanner extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900010;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_scan` (
                `id` BINARY(16) NOT NULL,
                `mode` VARCHAR(16) NOT NULL,
                `trigger_source` VARCHAR(32) NOT NULL,
                `status` VARCHAR(16) NOT NULL,
                `stages` JSON NOT NULL,
                `issue_counts` JSON NULL,
                `started_by` BINARY(16) NULL,
                `started_at` DATETIME(3) NOT NULL,
                `finished_at` DATETIME(3) NULL,
                `created_at` DATETIME(3) NOT NULL,
                `updated_at` DATETIME(3) NULL,
                PRIMARY KEY (`id`),
                KEY `idx.s25_guard25_scan.started_at` (`started_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        // `issue_key` identifies the same finding across scans, so "first found" survives re-scans and a finding
        // resolves itself once a complete scan no longer reports it.
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_scan_issue` (
                `id` BINARY(16) NOT NULL,
                `issue_key` CHAR(64) NOT NULL,
                `stage` VARCHAR(32) NOT NULL,
                `type` VARCHAR(64) NOT NULL,
                `severity` VARCHAR(16) NOT NULL,
                `severity_rank` TINYINT UNSIGNED NOT NULL,
                `title` VARCHAR(255) NOT NULL,
                `subject_type` VARCHAR(32) NULL,
                `subject_id` VARCHAR(64) NULL,
                `subject_label` VARCHAR(1024) NULL,
                `details` JSON NULL,
                `status` VARCHAR(16) NOT NULL DEFAULT 'open',
                `first_detected_at` DATETIME(3) NOT NULL,
                `last_detected_at` DATETIME(3) NOT NULL,
                `resolved_at` DATETIME(3) NULL,
                `last_scan_id` BINARY(16) NULL,
                `created_at` DATETIME(3) NOT NULL,
                `updated_at` DATETIME(3) NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uniq.s25_guard25_scan_issue.issue_key` (`issue_key`),
                KEY `idx.s25_guard25_scan_issue.status_rank` (`status`, `severity_rank`),
                KEY `idx.s25_guard25_scan_issue.stage` (`stage`, `status`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_file_baseline` (
                `path_hash` CHAR(64) NOT NULL,
                `path` VARCHAR(1024) NOT NULL,
                `accepted_sha256` CHAR(64) NULL,
                `current_sha256` CHAR(64) NULL,
                `size` BIGINT UNSIGNED NOT NULL DEFAULT 0,
                `mtime` INT UNSIGNED NOT NULL DEFAULT 0,
                `content_checked_sha256` CHAR(64) NULL,
                `cloud_checked_sha256` CHAR(64) NULL,
                `missing` TINYINT(1) NOT NULL DEFAULT 0,
                `created_at` DATETIME(3) NOT NULL,
                `updated_at` DATETIME(3) NULL,
                PRIMARY KEY (`path_hash`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_threat_cache` (
                `sha256` CHAR(64) NOT NULL,
                `verdict` VARCHAR(16) NOT NULL,
                `malicious` INT UNSIGNED NOT NULL DEFAULT 0,
                `suspicious` INT UNSIGNED NOT NULL DEFAULT 0,
                `checked_at` DATETIME(3) NOT NULL,
                `created_at` DATETIME(3) NOT NULL,
                `updated_at` DATETIME(3) NULL,
                PRIMARY KEY (`sha256`),
                KEY `idx.s25_guard25_threat_cache.checked_at` (`checked_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        // Leaked-password checks (Have I Been Pwned) per Administration user and customer: when checked and whether
        // the current password is known to be leaked. Never the password or a hash of it.
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_password_check` (
                `subject_type` VARCHAR(16) NOT NULL,
                `subject_id` BINARY(16) NOT NULL,
                `checked_at` DATETIME(3) NULL,
                `breached_at` DATETIME(3) NULL,
                `breach_count` INT NULL,
                `created_at` DATETIME(3) NOT NULL,
                `updated_at` DATETIME(3) NULL,
                PRIMARY KEY (`subject_type`, `subject_id`),
                KEY `idx.s25_guard25_password_check.breached` (`subject_type`, `breached_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
