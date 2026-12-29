<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * Phase 3 part 2: server-managed configuration lock. Single signed row, written
 * only by the plugin's CLI commands; there is deliberately no DAL definition, so
 * no Admin API, sync or entity write can reach it. No row is inserted: a missing
 * row means "locked" (fresh installs and upgrades start locked).
 */
final class Migration1763900007ConfigLock extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900007;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_config_lock` (
                `id` TINYINT UNSIGNED NOT NULL,
                `state` VARCHAR(16) NOT NULL,
                `expires_at` DATETIME(3) NULL,
                `changed_at` DATETIME(3) NOT NULL,
                `changed_by` VARCHAR(255) NOT NULL,
                `signature` BINARY(32) NOT NULL,
                `expiry_recorded` TINYINT(1) NOT NULL DEFAULT 0,
                PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
