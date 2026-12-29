<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Shopware\Core\Defaults;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Persists scan findings. The same finding keeps its row across scans (stable issue key), so "first found"
 * shows how long a problem has existed. A resolved finding that comes back is reopened with a new date.
 */
final class IssueStore
{
    public const STATUS_OPEN = 'open';
    public const STATUS_IGNORED = 'ignored';
    public const STATUS_RESOLVED = 'resolved';

    public const SEVERITY_RANK = ['critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1];

    public function __construct(private readonly Connection $connection)
    {
    }

    /**
     * @param array<string, mixed> $details
     */
    public function report(
        string $scanId,
        string $stage,
        string $type,
        string $severity,
        string $title,
        ?string $subjectType,
        ?string $subjectId,
        ?string $subjectLabel,
        array $details,
        string $keySuffix,
    ): void {
        $now = self::now();

        $this->connection->executeStatement(
            'INSERT INTO `s25_guard25_scan_issue`
                (`id`, `issue_key`, `stage`, `type`, `severity`, `severity_rank`, `title`, `subject_type`, `subject_id`,
                 `subject_label`, `details`, `status`, `first_detected_at`, `last_detected_at`, `last_scan_id`, `created_at`)
             VALUES (:id, :issueKey, :stage, :type, :severity, :rank, :title, :subjectType, :subjectId,
                 :subjectLabel, :details, :open, :now, :now, :scanId, :now)
             ON DUPLICATE KEY UPDATE
                `first_detected_at` = IF(`status` = :resolved, VALUES(`first_detected_at`), `first_detected_at`),
                `resolved_at` = IF(`status` = :resolved, NULL, `resolved_at`),
                `status` = IF(`status` = :resolved, :open, `status`),
                `severity` = VALUES(`severity`),
                `severity_rank` = VALUES(`severity_rank`),
                `title` = VALUES(`title`),
                `subject_label` = VALUES(`subject_label`),
                `details` = VALUES(`details`),
                `last_detected_at` = VALUES(`last_detected_at`),
                `last_scan_id` = VALUES(`last_scan_id`),
                `updated_at` = VALUES(`created_at`)',
            [
                'id' => Uuid::randomBytes(),
                'issueKey' => hash('sha256', implode('|', [$stage, $type, $subjectType, $subjectId, $keySuffix])),
                'stage' => $stage,
                'type' => $type,
                'severity' => $severity,
                'rank' => self::SEVERITY_RANK[$severity] ?? 1,
                'title' => mb_substr($title, 0, 255),
                'subjectType' => $subjectType,
                'subjectId' => $subjectId,
                'subjectLabel' => $subjectLabel !== null ? mb_substr($subjectLabel, 0, 1024) : null,
                'details' => json_encode($details, \JSON_THROW_ON_ERROR | \JSON_INVALID_UTF8_SUBSTITUTE),
                'open' => self::STATUS_OPEN,
                'resolved' => self::STATUS_RESOLVED,
                'now' => $now,
                'scanId' => Uuid::fromHexToBytes($scanId),
            ]
        );
    }

    /**
     * Resolves open issues of fully completed stages that this scan no longer reported.
     *
     * @param list<string> $stages
     * @param list<string> $partialTypes types that are re-checked per subject and must not be bulk-resolved
     */
    public function resolveNotReported(string $scanId, array $stages, array $partialTypes): void
    {
        if ($stages === []) {
            return;
        }

        $this->connection->executeStatement(
            'UPDATE `s25_guard25_scan_issue` SET `status` = :resolved, `resolved_at` = :now, `updated_at` = :now
             WHERE `status` = :open AND `stage` IN (:stages) AND `type` NOT IN (:partial)
               AND (`last_scan_id` IS NULL OR `last_scan_id` <> :scanId)',
            [
                'resolved' => self::STATUS_RESOLVED,
                'open' => self::STATUS_OPEN,
                'now' => self::now(),
                'stages' => $stages,
                'partial' => $partialTypes === [] ? [''] : $partialTypes,
                'scanId' => Uuid::fromHexToBytes($scanId),
            ],
            ['stages' => ArrayParameterType::STRING, 'partial' => ArrayParameterType::STRING]
        );
    }

    public function resolveSubject(string $type, string $subjectType, string $subjectId): void
    {
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_scan_issue` SET `status` = :resolved, `resolved_at` = :now, `updated_at` = :now
             WHERE `status` = :open AND `type` = :type AND `subject_type` = :subjectType AND `subject_id` = :subjectId',
            ['resolved' => self::STATUS_RESOLVED, 'open' => self::STATUS_OPEN, 'now' => self::now(),
             'type' => $type, 'subjectType' => $subjectType, 'subjectId' => $subjectId]
        );
    }

    /**
     * @param list<string> $types
     * @param list<string> $subjectIds
     */
    public function resolveSubjects(array $types, string $subjectType, array $subjectIds): void
    {
        foreach (array_chunk($subjectIds, 500) as $chunk) {
            $this->connection->executeStatement(
                'UPDATE `s25_guard25_scan_issue` SET `status` = :resolved, `resolved_at` = :now, `updated_at` = :now
                 WHERE `status` = :open AND `type` IN (:types) AND `subject_type` = :subjectType AND `subject_id` IN (:ids)',
                ['resolved' => self::STATUS_RESOLVED, 'open' => self::STATUS_OPEN, 'now' => self::now(), 'types' => $types,
                 'subjectType' => $subjectType, 'ids' => $chunk],
                ['types' => ArrayParameterType::STRING, 'ids' => ArrayParameterType::STRING]
            );
        }
    }

    /**
     * Resolves open issues of a type whose subject is no longer in the given (complete) list.
     *
     * @param list<string> $stillAffected subject ids
     */
    public function resolveTypeExceptSubjects(string $type, string $subjectType, array $stillAffected): void
    {
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_scan_issue` SET `status` = :resolved, `resolved_at` = :now, `updated_at` = :now
             WHERE `status` = :open AND `type` = :type AND `subject_type` = :subjectType AND `subject_id` NOT IN (:ids)',
            ['resolved' => self::STATUS_RESOLVED, 'open' => self::STATUS_OPEN, 'now' => self::now(), 'type' => $type,
             'subjectType' => $subjectType, 'ids' => $stillAffected === [] ? [''] : $stillAffected],
            ['ids' => ArrayParameterType::STRING]
        );
    }

    public function setStatus(string $issueId, string $status): bool
    {
        return $this->connection->executeStatement(
            'UPDATE `s25_guard25_scan_issue`
             SET `status` = :status, `resolved_at` = IF(:status = :resolved, :now, NULL), `updated_at` = :now
             WHERE `id` = :id',
            ['status' => $status, 'resolved' => self::STATUS_RESOLVED, 'now' => self::now(), 'id' => Uuid::fromHexToBytes($issueId)]
        ) > 0;
    }

    /**
     * @return array{type: string, subject_type: ?string, subject_id: ?string, subject_label: ?string}|null
     */
    public function find(string $issueId): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT `type`, `subject_type`, `subject_id`, `subject_label` FROM `s25_guard25_scan_issue` WHERE `id` = :id',
            ['id' => Uuid::fromHexToBytes($issueId)]
        );

        /** @var array{type: string, subject_type: ?string, subject_id: ?string, subject_label: ?string}|false $row */
        return $row === false ? null : $row;
    }

    /**
     * @param list<string> $types
     */
    public function resolveByTypes(array $types): void
    {
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_scan_issue` SET `status` = :resolved, `resolved_at` = :now, `updated_at` = :now
             WHERE `status` IN (:active) AND `type` IN (:types)',
            ['resolved' => self::STATUS_RESOLVED, 'now' => self::now(), 'active' => [self::STATUS_OPEN, self::STATUS_IGNORED], 'types' => $types],
            ['active' => ArrayParameterType::STRING, 'types' => ArrayParameterType::STRING]
        );
    }

    /**
     * @return array{open: int, ignored: int, resolved: int}
     */
    public function statusCounts(): array
    {
        $counts = [self::STATUS_OPEN => 0, self::STATUS_IGNORED => 0, self::STATUS_RESOLVED => 0];
        foreach ($this->connection->fetchAllKeyValue('SELECT `status`, COUNT(*) FROM `s25_guard25_scan_issue` GROUP BY `status`') as $status => $count) {
            if (isset($counts[$status])) {
                $counts[$status] = (int) $count;
            }
        }

        return $counts;
    }

    /**
     * @return array<string, int> open issues per severity
     */
    public function openCounts(): array
    {
        $counts = array_fill_keys(array_keys(self::SEVERITY_RANK), 0);
        foreach ($this->connection->fetchAllKeyValue(
            'SELECT `severity`, COUNT(*) FROM `s25_guard25_scan_issue` WHERE `status` = :open GROUP BY `severity`',
            ['open' => self::STATUS_OPEN]
        ) as $severity => $count) {
            $counts[(string) $severity] = (int) $count;
        }

        return $counts;
    }

    public function countForStage(string $scanId, string $stage): int
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM `s25_guard25_scan_issue` WHERE `stage` = :stage AND `status` = :open AND `last_scan_id` = :scanId',
            ['stage' => $stage, 'open' => self::STATUS_OPEN, 'scanId' => Uuid::fromHexToBytes($scanId)]
        );
    }

    /**
     * New open critical/high findings first seen at or after $since, for the scan summary email.
     *
     * @return list<array{severity: string, title: string, subject_label: ?string}>
     */
    public function newSevereSince(string $since): array
    {
        /** @var list<array{severity: string, title: string, subject_label: ?string}> $rows */
        $rows = $this->connection->fetchAllAssociative(
            'SELECT `severity`, `title`, `subject_label` FROM `s25_guard25_scan_issue`
             WHERE `status` = :open AND `severity_rank` >= 3 AND `first_detected_at` >= :since
             ORDER BY `severity_rank` DESC, `first_detected_at` LIMIT 25',
            ['open' => self::STATUS_OPEN, 'since' => $since]
        );

        return $rows;
    }

    public function purgeResolvedBefore(string $before): void
    {
        $this->connection->executeStatement(
            'DELETE FROM `s25_guard25_scan_issue` WHERE `status` = :resolved AND `resolved_at` < :before',
            ['resolved' => self::STATUS_RESOLVED, 'before' => $before]
        );
    }

    /**
     * Findings for the Security Center, newest problems of the highest severity first.
     *
     * @param list<string> $statuses
     *
     * @return array{total: int, items: list<array<string, mixed>>}
     */
    public function list(array $statuses, ?string $severity, ?string $stage, int $page, int $limit): array
    {
        $where = ['`status` IN (:statuses)'];
        $params = ['statuses' => $statuses];
        $types = ['statuses' => ArrayParameterType::STRING];
        if ($severity !== null) {
            $where[] = '`severity` = :severity';
            $params['severity'] = $severity;
        }
        if ($stage !== null) {
            $where[] = '`stage` = :stage';
            $params['stage'] = $stage;
        }
        $limit = max(1, min(100, $limit));
        $offset = max(0, $page - 1) * $limit;
        $condition = implode(' AND ', $where);

        $total = (int) $this->connection->fetchOne('SELECT COUNT(*) FROM `s25_guard25_scan_issue` WHERE ' . $condition, $params, $types);
        $rows = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(`id`)) AS `id`, `stage`, `type`, `severity`, `title`, `subject_type`, `subject_id`, `subject_label`, `details`,
                    `status`, `first_detected_at`, `last_detected_at`, `resolved_at`
             FROM `s25_guard25_scan_issue` WHERE ' . $condition . '
             ORDER BY `severity_rank` DESC, `last_detected_at` DESC LIMIT ' . $limit . ' OFFSET ' . $offset,
            $params,
            $types
        );

        return ['total' => $total, 'items' => array_map(static fn (array $row): array => [
            'id' => $row['id'], 'stage' => $row['stage'], 'type' => $row['type'], 'severity' => $row['severity'], 'title' => $row['title'],
            'subjectType' => $row['subject_type'], 'subjectId' => $row['subject_id'], 'subjectLabel' => $row['subject_label'],
            'details' => $row['details'] !== null ? json_decode((string) $row['details'], true) : null, 'status' => $row['status'],
            'firstDetectedAt' => $row['first_detected_at'], 'lastDetectedAt' => $row['last_detected_at'], 'resolvedAt' => $row['resolved_at'],
        ], $rows)];
    }

    /**
     * @param list<string> $types
     */
    public function countOpen(array $types): int
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM `s25_guard25_scan_issue` WHERE `status` = :open AND `type` IN (:types)',
            ['open' => self::STATUS_OPEN, 'types' => $types],
            ['types' => ArrayParameterType::STRING]
        );
    }

    public static function now(): string
    {
        return (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(Defaults::STORAGE_DATE_TIME_FORMAT);
    }
}
