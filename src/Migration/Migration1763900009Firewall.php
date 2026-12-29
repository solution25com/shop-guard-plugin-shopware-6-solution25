<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * Storefront login protection and site-wide IP bans (attack probes, manual bans). Administration logins keep
 * their own lockout (s25_guard25_login_attempt). Raw DBAL tables, no DAL definition. Additive only.
 */
final class Migration1763900009Firewall extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900009;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_ip_ban` (
                `id` BINARY(16) NOT NULL,
                `ip` VARCHAR(64) NOT NULL,
                `reason` VARCHAR(32) NOT NULL,
                `area` VARCHAR(32) NULL,
                `scope` VARCHAR(16) NOT NULL,
                `lockout_count` INT UNSIGNED NOT NULL DEFAULT 1,
                `last_lockout_at` DATETIME(3) NOT NULL,
                `expires_at` DATETIME(3) NULL,
                `note` VARCHAR(255) NULL,
                `created_at` DATETIME(3) NOT NULL,
                `updated_at` DATETIME(3) NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uniq.s25_guard25_ip_ban.ip` (`ip`),
                KEY `idx.s25_guard25_ip_ban.expires` (`expires_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_storefront_failure` (
                `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                `ip` VARCHAR(64) NOT NULL,
                `identifier` VARCHAR(255) NULL,
                `created_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`id`),
                KEY `idx.s25_guard25_storefront_failure.ip` (`ip`, `created_at`),
                KEY `idx.s25_guard25_storefront_failure.created` (`created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
