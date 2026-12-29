<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * Weak password audit results. No password and no matched word is stored: only the status, the pattern category, the
 * progress and a SHA-256 fingerprint of the password hash (to notice a password change). Additive only.
 */
final class Migration1763900008WeakPassword extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900008;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_weak_password` (
                `user_id` BINARY(16) NOT NULL,
                `hash_fingerprint` BINARY(32) NOT NULL,
                `list_signature` BINARY(32) NOT NULL,
                `depth` VARCHAR(16) NOT NULL,
                `status` VARCHAR(16) NOT NULL,
                `category` VARCHAR(16) NULL,
                `checked` INT UNSIGNED NOT NULL DEFAULT 0,
                `total` INT UNSIGNED NOT NULL DEFAULT 0,
                `detected_at` DATETIME(3) NULL,
                `checked_at` DATETIME(3) NULL,
                PRIMARY KEY (`user_id`),
                KEY `idx.s25_guard25_weak_password.status` (`status`),
                CONSTRAINT `fk.s25_guard25_weak_password.user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
