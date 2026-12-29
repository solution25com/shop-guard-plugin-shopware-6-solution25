<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1766500000AdminSession extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1766500000;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_admin_session` (
                `id` BINARY(16) NOT NULL,
                `user_id` BINARY(16) NOT NULL,
                `kind` VARCHAR(16) NOT NULL,
                `refresh_hash` BINARY(32) NOT NULL,
                `refresh_token_id` VARCHAR(80) NULL,
                `first_ip` VARCHAR(45) NULL,
                `last_ip` VARCHAR(45) NULL,
                `user_agent` VARCHAR(255) NULL,
                `created_at` DATETIME(3) NOT NULL,
                `last_used_at` DATETIME(3) NOT NULL,
                `expires_at` DATETIME(3) NOT NULL,
                `ended_at` DATETIME(3) NULL,
                `end_reason` VARCHAR(64) NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uniq.s25_guard25_admin_session.refresh` (`refresh_hash`),
                KEY `idx.s25_guard25_admin_session.user` (`user_id`, `ended_at`),
                KEY `idx.s25_guard25_admin_session.expiry` (`expires_at`),
                CONSTRAINT `fk.s25_guard25_admin_session.user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_session_token` (
                `token_hash` BINARY(32) NOT NULL,
                `session_id` BINARY(16) NOT NULL,
                `revoked` TINYINT(1) NOT NULL DEFAULT 0,
                `expires_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`token_hash`),
                KEY `idx.s25_guard25_session_token.session` (`session_id`),
                KEY `idx.s25_guard25_session_token.expiry` (`expires_at`),
                CONSTRAINT `fk.s25_guard25_session_token.session` FOREIGN KEY (`session_id`) REFERENCES `s25_guard25_admin_session` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
