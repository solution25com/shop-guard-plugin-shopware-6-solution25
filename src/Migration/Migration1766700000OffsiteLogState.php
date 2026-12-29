<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

final class Migration1766700000OffsiteLogState extends MigrationStep
{
    private const PENDING = 1;
    private const NOT_QUEUED = 0;
    private const LEGACY_STATE_KEY = 'offsite_log';
    private const SETTING = 'Solu1Guard25.config.offsiteLogEnabled';

    public function getCreationTimestamp(): int
    {
        return 1766700000;
    }

    public function update(Connection $connection): void
    {
        $columns = $connection->fetchFirstColumn(
            "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's25_guard25_audit'"
        );
        if ($columns === [] || \in_array('offsite_state', $columns, true)) {
            return;
        }
        $connection->executeStatement(
            'ALTER TABLE `s25_guard25_audit`
                ADD COLUMN `offsite_state` TINYINT UNSIGNED NOT NULL DEFAULT 0,
                ADD COLUMN `offsite_error` VARCHAR(100) NULL,
                ADD KEY `idx_s25_audit_offsite` (`offsite_state`, `id`)'
        );
        $this->queueUnsent($connection);
    }

    public function updateDestructive(Connection $connection): void
    {
    }

    private function queueUnsent(Connection $connection): void
    {
        $stateTable = $connection->fetchOne(
            "SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's25_guard25_state'"
        );
        if ($stateTable === false) {
            return;
        }
        $raw = $connection->fetchOne('SELECT `state_value` FROM `s25_guard25_state` WHERE `state_key` = :k', ['k' => self::LEGACY_STATE_KEY]);
        $state = \is_string($raw) ? json_decode($raw, true) : null;
        if (!\is_array($state) || !\is_int($state['cursor'] ?? null)) {
            return;
        }
        $flushUntil = \is_int($state['flushUntil'] ?? null) ? $state['flushUntil'] : null;
        if ($flushUntil === null && !$this->enabled($connection)) {
            return;
        }
        $gaps = array_values(array_filter(array_keys(\is_array($state['gaps'] ?? null) ? $state['gaps'] : []), static fn (mixed $id): bool => \is_int($id)));
        $connection->executeStatement(
            'UPDATE `s25_guard25_audit` SET `offsite_state` = :pending
             WHERE `offsite_state` = :none AND `id` <= :until AND (`id` > :cursor OR `id` IN (:gaps))',
            [
                'pending' => self::PENDING,
                'none' => self::NOT_QUEUED,
                'until' => $flushUntil ?? \PHP_INT_MAX,
                'cursor' => $state['cursor'],
                'gaps' => $gaps === [] ? [0] : $gaps,
            ],
            ['gaps' => ArrayParameterType::INTEGER],
        );
    }

    private function enabled(Connection $connection): bool
    {
        $raw = $connection->fetchOne(
            'SELECT `configuration_value` FROM `system_config` WHERE `configuration_key` = :key AND `sales_channel_id` IS NULL',
            ['key' => self::SETTING],
        );
        $decoded = \is_string($raw) ? json_decode($raw, true) : null;
        $value = \is_array($decoded) ? ($decoded['_value'] ?? null) : null;

        return $value === null || (bool) $value;
    }
}
