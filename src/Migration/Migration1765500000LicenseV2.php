<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1765500000LicenseV2 extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1765500000;
    }

    public function update(Connection $connection): void
    {
        $columns = $connection->fetchFirstColumn("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's25_guard25_license'");
        if ($columns !== [] && !\in_array('instance_id', $columns, true)) {
            $connection->executeStatement('DROP TABLE `s25_guard25_license`');
        }
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_license` (
                `id` TINYINT UNSIGNED NOT NULL,
                `license_key` TEXT NOT NULL,
                `key_hint` VARCHAR(64) NOT NULL,
                `instance_id` VARCHAR(64) NOT NULL,
                `status` VARCHAR(24) NOT NULL,
                `plan_id` VARCHAR(32) NULL,
                `plan_name` VARCHAR(64) NULL,
                `shop_limit` INT UNSIGNED NULL,
                `shops_used` INT UNSIGNED NULL,
                `features` TEXT NULL,
                `licensed_to` VARCHAR(255) NULL,
                `paid_until` DATETIME(3) NULL,
                `grace_until` DATETIME(3) NULL,
                `token` TEXT NULL,
                `token_expires_at` DATETIME(3) NULL,
                `telemetry_consent` TINYINT(1) NOT NULL DEFAULT 0,
                `activated_at` DATETIME(3) NULL,
                `last_checked_at` DATETIME(3) NULL,
                `last_error` VARCHAR(64) NULL,
                `updated_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
