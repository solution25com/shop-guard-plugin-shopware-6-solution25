<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;

final class CloudThreatLog
{
    private const MAX_PATHS = 5;

    public function __construct(private readonly Connection $connection)
    {
    }

    public function lookupsToday(): int
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM `s25_guard25_threat_cache` WHERE `checked_at` >= :today',
            ['today' => (new \DateTimeImmutable('today', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s')]
        );
    }

    /**
     * @return list<array{sha256: string, verdict: string, malicious: int, suspicious: int, checkedAt: string, paths: list<string>}>
     */
    public function recent(int $limit): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT `sha256`, `verdict`, `malicious`, `suspicious`, `checked_at` FROM `s25_guard25_threat_cache`
             ORDER BY `checked_at` DESC LIMIT ' . max(1, min($limit, 500))
        );
        if ($rows === []) {
            return [];
        }

        $hashes = array_column($rows, 'sha256');
        $paths = [];
        foreach ([
            'SELECT `current_sha256` AS `sha`, `path` FROM `s25_guard25_file_baseline` WHERE `missing` = 0 AND `current_sha256` IN (:hashes)',
            'SELECT JSON_UNQUOTE(JSON_EXTRACT(`details`, \'$.sha256\')) AS `sha`, `subject_label` AS `path` FROM `s25_guard25_scan_issue`
             WHERE `subject_type` = \'file\' AND JSON_UNQUOTE(JSON_EXTRACT(`details`, \'$.sha256\')) IN (:hashes)',
        ] as $sql) {
            foreach ($this->connection->fetchAllAssociative($sql, ['hashes' => $hashes], ['hashes' => ArrayParameterType::STRING]) as $row) {
                $sha = (string) $row['sha'];
                $path = (string) $row['path'];
                if (!\in_array($path, $paths[$sha] ?? [], true) && \count($paths[$sha] ?? []) < self::MAX_PATHS) {
                    $paths[$sha][] = $path;
                }
            }
        }

        return array_map(static fn (array $row): array => [
            'sha256' => (string) $row['sha256'],
            'verdict' => (string) $row['verdict'],
            'malicious' => (int) $row['malicious'],
            'suspicious' => (int) $row['suspicious'],
            'checkedAt' => (string) $row['checked_at'],
            'paths' => $paths[(string) $row['sha256']] ?? [],
        ], $rows);
    }
}
