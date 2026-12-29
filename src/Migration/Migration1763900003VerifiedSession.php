<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * A verified 2FA session follows the OAuth refresh-token chain, so automatic
 * access-token refreshes keep the second-factor state without a new code.
 */
final class Migration1763900003VerifiedSession extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1763900003;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS `s25_guard25_verified_session` (
                `refresh_hash` BINARY(32) NOT NULL,
                `user_id` BINARY(16) NOT NULL,
                `verified_at` DATETIME(3) NOT NULL,
                `expires_at` DATETIME(3) NOT NULL,
                PRIMARY KEY (`refresh_hash`),
                KEY `idx.s25_guard25_verified_session.expiry` (`expires_at`),
                KEY `idx.s25_guard25_verified_session.user` (`user_id`),
                CONSTRAINT `fk.s25_guard25_verified_session.user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);

        $exists = $connection->fetchOne(
            'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table AND COLUMN_NAME = :column',
            ['table' => 's25_guard25_verified_token', 'column' => 'refresh_hash']
        );
        if (!$exists) {
            $connection->executeStatement('ALTER TABLE `s25_guard25_verified_token` ADD COLUMN `refresh_hash` BINARY(32) NULL AFTER `user_id`');
        }
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
