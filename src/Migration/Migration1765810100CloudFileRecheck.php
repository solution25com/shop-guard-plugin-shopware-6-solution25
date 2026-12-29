<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1765810100CloudFileRecheck extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1765810100;
    }

    public function update(Connection $connection): void
    {
        $columns = $connection->fetchFirstColumn(
            "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's25_guard25_file_baseline'"
        );
        if (!\in_array('content_checked_sha256', $columns, true)) {
            return;
        }
        $connection->executeStatement('UPDATE `s25_guard25_file_baseline` SET `content_checked_sha256` = NULL WHERE `content_checked_sha256` IS NOT NULL');
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
