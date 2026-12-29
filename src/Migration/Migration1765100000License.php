<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1765100000License extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1765100000;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_license` (
                `id` TINYINT UNSIGNED NOT NULL,
                `license_key` VARCHAR(64) NOT NULL,
                `key_hint` VARCHAR(16) NOT NULL,
                `status` VARCHAR(24) NOT NULL,
                `billing_interval` VARCHAR(16) NULL,
                `period_end` DATETIME(3) NULL,
                `token` TEXT NULL,
                `token_expires_at` DATETIME(3) NULL,
                `shop_id` VARCHAR(64) NULL,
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
