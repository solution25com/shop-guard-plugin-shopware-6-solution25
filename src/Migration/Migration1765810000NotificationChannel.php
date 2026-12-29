<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1765810000NotificationChannel extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1765810000;
    }

    public function update(Connection $connection): void
    {
        $columns = $connection->fetchFirstColumn(
            "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's25_guard25_notification'"
        );
        if ($columns === [] || \in_array('channel', $columns, true)) {
            return;
        }
        $connection->executeStatement(
            "ALTER TABLE `s25_guard25_notification` ADD COLUMN `channel` VARCHAR(16) NOT NULL DEFAULT 'mail' AFTER `recipient`"
        );
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
