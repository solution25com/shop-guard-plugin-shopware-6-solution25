<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1763900001TwoFactor extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900001;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_2fa` (
                `user_id` BINARY(16) NOT NULL,
                `secret` VARBINARY(255) NULL,
                `pending_secret` VARBINARY(255) NULL,
                `pending_expires_at` DATETIME(3) NULL,
                `enabled` TINYINT(1) NOT NULL DEFAULT 0,
                `last_accepted_step` BIGINT NOT NULL DEFAULT -1,
                `grace_deadline` DATETIME(3) NULL,
                `updated_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`user_id`),
                CONSTRAINT `fk.s25_guard25_2fa.user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_recovery_code` (
                `user_id` BINARY(16) NOT NULL,
                `code_hash` BINARY(32) NOT NULL,
                PRIMARY KEY (`user_id`, `code_hash`),
                CONSTRAINT `fk.s25_guard25_recovery.user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_verified_token` (
                `token_hash` BINARY(32) NOT NULL,
                `user_id` BINARY(16) NOT NULL,
                `expires_at` DATETIME(3) NOT NULL,
                `verified_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`token_hash`),
                KEY `idx.s25_guard25_verified_token.expiry` (`expires_at`),
                KEY `idx.s25_guard25_verified_token.user` (`user_id`),
                CONSTRAINT `fk.s25_guard25_verified_token.user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
