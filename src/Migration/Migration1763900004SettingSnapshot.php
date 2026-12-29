<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * Shopware resets plugin configuration to defaults on (re)install, even after
 * "uninstall --keep-user-data". The plugin snapshots its settings here on such
 * an uninstall and restores them on the next install, so enforcement is not
 * silently switched off.
 */
final class Migration1763900004SettingSnapshot extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900004;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_setting_snapshot` (
                `configuration_key` VARCHAR(255) NOT NULL,
                `configuration_value` JSON NOT NULL,
                `created_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`configuration_key`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
