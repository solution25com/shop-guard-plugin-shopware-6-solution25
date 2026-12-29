<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1763900002Audit extends MigrationStep
{
    public function getCreationTimestamp(): int { return 1763900002; }
    public function update(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS s25_guard25_audit (
                id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                event VARCHAR(100) NOT NULL,
                occurred_at DATETIME(3) NOT NULL,
                context JSON NOT NULL,
                PRIMARY KEY (id),
                KEY idx_s25_audit_retention (occurred_at),
                KEY idx_s25_audit_event (event, occurred_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }
    public function updateDestructive(Connection $connection): void {}
}
