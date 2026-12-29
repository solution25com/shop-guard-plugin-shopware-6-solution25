<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1763900000LoginAttempts extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900000;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_login_attempt` (
                `ip` VARCHAR(45) NOT NULL,
                `failures` INT UNSIGNED NOT NULL DEFAULT 0,
                `last_attempt_at` DATETIME(3) NOT NULL,
                `locked_until` DATETIME(3) NULL,
                PRIMARY KEY (`ip`),
                KEY `idx.s25_guard25_login_attempt.cleanup` (`last_attempt_at`, `locked_until`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
