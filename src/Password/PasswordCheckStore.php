<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Solu1Guard25\Scanner\IssueStore;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Results of leaked-password checks (Have I Been Pwned). Stores only when a password was checked and whether it is known to be
 * leaked (with the breach count), never the password or any hash of it.
 */
final class PasswordCheckStore
{
    public const ADMIN = 'admin_user';
    public const CUSTOMER = 'customer';

    public function __construct(private readonly Connection $connection)
    {
    }

    public function markClean(string $type, string $id): void
    {
        $this->connection->executeStatement(
            'INSERT INTO `s25_guard25_password_check` (`subject_type`, `subject_id`, `checked_at`, `breached_at`, `breach_count`, `created_at`)
             VALUES (:type, :id, :now, NULL, NULL, :now)
             ON DUPLICATE KEY UPDATE `checked_at` = VALUES(`checked_at`), `breached_at` = NULL, `breach_count` = NULL, `updated_at` = VALUES(`created_at`)',
            ['type' => $type, 'id' => Uuid::fromHexToBytes($id), 'now' => IssueStore::now()]
        );
    }

    /**
     * @return bool true when the leak is new (not known before), e.g. to alert once
     */
    public function markBreached(string $type, string $id, int $count): bool
    {
        $known = $this->connection->fetchOne(
            'SELECT 1 FROM `s25_guard25_password_check` WHERE `subject_type` = :type AND `subject_id` = :id AND `breached_at` IS NOT NULL',
            ['type' => $type, 'id' => Uuid::fromHexToBytes($id)]
        ) !== false;

        $this->connection->executeStatement(
            'INSERT INTO `s25_guard25_password_check` (`subject_type`, `subject_id`, `checked_at`, `breached_at`, `breach_count`, `created_at`)
             VALUES (:type, :id, :now, :now, :count, :now)
             ON DUPLICATE KEY UPDATE `checked_at` = VALUES(`checked_at`), `breached_at` = COALESCE(`breached_at`, VALUES(`breached_at`)),
                `breach_count` = VALUES(`breach_count`), `updated_at` = VALUES(`created_at`)',
            ['type' => $type, 'id' => Uuid::fromHexToBytes($id), 'now' => IssueStore::now(), 'count' => $count]
        );

        return !$known;
    }

    /**
     * @return array{breach_count: int, breached_at: string}|null the known leak of an Administration user's current password
     */
    public function adminBreach(string $userId): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT `breach_count`, `breached_at` FROM `s25_guard25_password_check` WHERE `subject_type` = :type AND `subject_id` = :id AND `breached_at` IS NOT NULL',
            ['type' => self::ADMIN, 'id' => Uuid::fromHexToBytes($userId)]
        );

        return $row === false ? null : ['breach_count' => (int) $row['breach_count'], 'breached_at' => (string) $row['breached_at']];
    }

    public function forget(string $type, string $id): void
    {
        $this->connection->executeStatement(
            'DELETE FROM `s25_guard25_password_check` WHERE `subject_type` = :type AND `subject_id` = :id',
            ['type' => $type, 'id' => Uuid::fromHexToBytes($id)]
        );
    }

    /**
     * A new password was set: an old leak no longer applies. It is checked again at the next login.
     *
     * @param list<string> $ids
     */
    public function clearBreached(string $type, array $ids): void
    {
        if ($ids === []) {
            return;
        }

        $this->connection->executeStatement(
            'UPDATE `s25_guard25_password_check` SET `breached_at` = NULL, `breach_count` = NULL WHERE `subject_type` = :type AND `subject_id` IN (:ids)',
            ['type' => $type, 'ids' => Uuid::fromHexToBytesList($ids)],
            ['ids' => ArrayParameterType::BINARY]
        );
    }

    /**
     * @return list<array{id: string, label: string, breach_count: int|string, breached_at: string}>
     */
    public function breachedAdmins(): array
    {
        /** @var list<array{id: string, label: string, breach_count: int|string, breached_at: string}> $rows */
        $rows = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(`user`.`id`)) AS `id`, CONCAT(`user`.`username`, \' (\', `user`.`email`, \')\') AS `label`, `check`.`breach_count`, `check`.`breached_at`
             FROM `s25_guard25_password_check` `check` INNER JOIN `user` ON `user`.`id` = `check`.`subject_id`
             WHERE `check`.`subject_type` = :type AND `check`.`breached_at` IS NOT NULL',
            ['type' => self::ADMIN]
        );

        return $rows;
    }

    /**
     * @return list<array{id: string, label: string, breach_count: int|string, breached_at: string}>
     */
    public function breachedCustomers(int $limit): array
    {
        /** @var list<array{id: string, label: string, breach_count: int|string, breached_at: string}> $rows */
        $rows = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(`customer`.`id`)) AS `id`, CONCAT(`customer`.`email`, \' (\', `customer`.`first_name`, \' \', `customer`.`last_name`, \')\') AS `label`,
                    `check`.`breach_count`, `check`.`breached_at`
             FROM `s25_guard25_password_check` `check` INNER JOIN `customer` ON `customer`.`id` = `check`.`subject_id`
             WHERE `check`.`subject_type` = :type AND `check`.`breached_at` IS NOT NULL
             ORDER BY `check`.`breached_at` LIMIT ' . max(1, $limit),
            ['type' => self::CUSTOMER]
        );

        return $rows;
    }

    /**
     * Ends the saved logins (refresh tokens) of admins whose password was not checked within the last
     * $days days, so they log in with their password again and it is checked against the latest leaks.
     *
     * @return int admins signed out
     */
    public function endStaleAdminSessions(int $days): int
    {
        $before = (new \DateTimeImmutable(\sprintf('-%d days', $days), new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.v');
        $userIds = $this->connection->fetchFirstColumn(
            'SELECT DISTINCT `token`.`user_id` FROM `refresh_token` `token`
             LEFT JOIN `s25_guard25_password_check` `check` ON `check`.`subject_type` = :type AND `check`.`subject_id` = `token`.`user_id`
             WHERE `check`.`checked_at` IS NULL OR `check`.`checked_at` < :before',
            ['type' => self::ADMIN, 'before' => $before]
        );
        if ($userIds === []) {
            return 0;
        }

        $this->connection->executeStatement(
            'DELETE FROM `refresh_token` WHERE `user_id` IN (:ids)',
            ['ids' => $userIds],
            ['ids' => ArrayParameterType::BINARY]
        );

        return \count($userIds);
    }
}
