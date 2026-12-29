<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1765600000IpReputation extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1765600000;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_ip_reputation` (
                `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                `family` TINYINT UNSIGNED NOT NULL,
                `range_start` VARBINARY(16) NOT NULL,
                `range_end` VARBINARY(16) NOT NULL,
                PRIMARY KEY (`id`),
                KEY `idx.s25_guard25_ip_reputation.start` (`family`, `range_start`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
