<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;

/** @phpstan-type BaselineRow array{path: string, accepted_sha256: ?string, current_sha256: ?string, size: int|string, mtime: int|string, content_checked_sha256: ?string, missing: int|string} */
final class FileBaseline
{
    private const BATCH = 500;

    /**
     * @var list<array<string, mixed>>
     */
    private array $buffer = [];

    public function __construct(
        private readonly Connection $connection,
        private readonly FileScope $scope,
    ) {
    }

    /**
     * @return array<string, BaselineRow> keyed by path hash
     */
    public function loadAll(): array
    {
        /** @var array<string, BaselineRow> $rows */
        $rows = $this->connection->fetchAllAssociativeIndexed(
            'SELECT `path_hash`, `path`, `accepted_sha256`, `current_sha256`, `size`, `mtime`, `content_checked_sha256`, `missing`
             FROM `s25_guard25_file_baseline`'
        );

        return $rows;
    }

    public function isEmpty(): bool
    {
        return $this->connection->fetchOne('SELECT 1 FROM `s25_guard25_file_baseline` LIMIT 1') === false;
    }

    /** @param bool $existingState */
    public function record(string $path, string $sha256, int $size, int $mtime, bool $accept, bool $existingState = false): void
    {
        $this->buffer[] = [
            'path_hash' => self::pathHash($path),
            'path' => $path,
            'accepted' => $accept || $existingState ? $sha256 : null,
            'current' => $sha256,
            'size' => $size,
            'mtime' => $mtime,
            'checked' => $existingState ? $sha256 : null,
        ];

        if (\count($this->buffer) >= self::BATCH) {
            $this->flush();
        }
    }

    public function flush(): void
    {
        if ($this->buffer === []) {
            return;
        }

        $now = IssueStore::now();
        $values = [];
        $params = [];
        foreach ($this->buffer as $i => $row) {
            $values[] = "(:h$i, :p$i, :a$i, :c$i, :s$i, :m$i, :v$i, 0, :now)";
            $params += [
                "h$i" => $row['path_hash'], "p$i" => $row['path'], "a$i" => $row['accepted'], "c$i" => $row['current'],
                "s$i" => $row['size'], "m$i" => $row['mtime'], "v$i" => $row['checked'],
            ];
        }
        $params['now'] = $now;

        $this->connection->executeStatement(
            'INSERT INTO `s25_guard25_file_baseline` (`path_hash`, `path`, `accepted_sha256`, `current_sha256`, `size`, `mtime`, `cloud_checked_sha256`, `missing`, `created_at`)
             VALUES ' . implode(', ', $values) . '
             ON DUPLICATE KEY UPDATE
                `accepted_sha256` = COALESCE(VALUES(`accepted_sha256`), `accepted_sha256`),
                `cloud_checked_sha256` = COALESCE(VALUES(`cloud_checked_sha256`), `cloud_checked_sha256`),
                `current_sha256` = VALUES(`current_sha256`),
                `size` = VALUES(`size`),
                `mtime` = VALUES(`mtime`),
                `missing` = 0,
                `updated_at` = VALUES(`created_at`)',
            $params
        );

        $this->buffer = [];
    }

    /**
     * @param list<string> $pathHashes
     */
    public function markMissing(array $pathHashes): void
    {
        foreach (array_chunk($pathHashes, self::BATCH) as $chunk) {
            $this->connection->executeStatement(
                'UPDATE `s25_guard25_file_baseline` SET `missing` = 1, `updated_at` = :now WHERE `path_hash` IN (:hashes)',
                ['now' => IssueStore::now(), 'hashes' => $chunk],
                ['hashes' => ArrayParameterType::STRING]
            );
        }
    }

    /**
     * @param list<string> $pathHashes
     */
    public function deleteRows(array $pathHashes): void
    {
        foreach (array_chunk($pathHashes, self::BATCH) as $chunk) {
            $this->connection->executeStatement(
                'DELETE FROM `s25_guard25_file_baseline` WHERE `path_hash` IN (:hashes)',
                ['hashes' => $chunk],
                ['hashes' => ArrayParameterType::STRING]
            );
        }
    }

    public function accept(string $pathHash): void
    {
        $this->connection->executeStatement('DELETE FROM `s25_guard25_file_baseline` WHERE `path_hash` = :h AND `missing` = 1', ['h' => $pathHash]);
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_file_baseline` SET `accepted_sha256` = `current_sha256`, `updated_at` = :now WHERE `path_hash` = :h',
            ['h' => $pathHash, 'now' => IssueStore::now()]
        );
    }

    /**
     * @param array<string, string> $sha256ByPathHash
     *
     * @return list<string>
     */
    public function acceptVerified(array $sha256ByPathHash): array
    {
        $accepted = [];
        foreach ($sha256ByPathHash as $pathHash => $sha256) {
            $changed = $this->connection->executeStatement(
                'UPDATE `s25_guard25_file_baseline` SET `accepted_sha256` = `current_sha256`, `updated_at` = :now
                 WHERE `path_hash` = :h AND `current_sha256` = :sha AND `missing` = 0
                   AND (`accepted_sha256` IS NULL OR `accepted_sha256` <> `current_sha256`)',
                ['h' => (string) $pathHash, 'sha' => $sha256, 'now' => IssueStore::now()]
            );
            if ($changed > 0) {
                $accepted[] = (string) $pathHash;
            }
        }

        return $accepted;
    }

    public function acceptAll(): void
    {
        $this->connection->executeStatement('DELETE FROM `s25_guard25_file_baseline` WHERE `missing` = 1');
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_file_baseline` SET `accepted_sha256` = `current_sha256`, `updated_at` = :now
             WHERE `accepted_sha256` IS NULL OR `accepted_sha256` <> `current_sha256`',
            ['now' => IssueStore::now()]
        );
    }

    public function acceptDirectory(string $relativeDirectory): void
    {
        $relativeDirectory = trim($relativeDirectory, '/');
        if ($relativeDirectory === '') {
            return;
        }

        $seen = [];
        foreach ($this->scope->watchedFiles($relativeDirectory) as $path => $file) {
            $sha = hash_file('sha256', $file->getPathname());
            if ($sha === false) {
                continue;
            }
            $seen[self::pathHash($path)] = true;
            $this->record($path, $sha, (int) $file->getSize(), (int) $file->getMTime(), true);
        }
        $this->flush();

        $this->connection->executeStatement(
            'UPDATE `s25_guard25_file_baseline` SET `accepted_sha256` = `current_sha256`, `content_checked_sha256` = NULL, `updated_at` = :now
             WHERE `path` LIKE :prefix',
            ['now' => IssueStore::now(), 'prefix' => addcslashes($relativeDirectory, '%_') . '/%']
        );

        $gone = array_values(array_diff(
            $this->connection->fetchFirstColumn('SELECT `path_hash` FROM `s25_guard25_file_baseline` WHERE `path` LIKE :prefix', ['prefix' => addcslashes($relativeDirectory, '%_') . '/%']),
            array_keys($seen)
        ));
        $this->deleteRows($gone);
    }

    /**
     * @return list<array{path_hash: string, path: string, current_sha256: string, accepted_sha256: ?string}>
     */
    public function contentScanBatch(string $afterPathHash, int $limit, bool $all): array
    {
        $limit = max(1, min(5000, $limit));
        /** @var list<array{path_hash: string, path: string, current_sha256: string, accepted_sha256: ?string}> $rows */
        $rows = $this->connection->fetchAllAssociative(
            'SELECT `path_hash`, `path`, `current_sha256`, `accepted_sha256` FROM `s25_guard25_file_baseline`
             WHERE `missing` = 0 AND `current_sha256` IS NOT NULL AND `path_hash` > :after'
            . ($all ? '' : ' AND (`content_checked_sha256` IS NULL OR `content_checked_sha256` <> `current_sha256`)')
            . ' ORDER BY `path_hash` LIMIT ' . $limit,
            ['after' => $afterPathHash]
        );

        return $rows;
    }

    /**
     * @param list<string> $pathHashes
     */
    public function markContentChecked(array $pathHashes): void
    {
        foreach (array_chunk($pathHashes, self::BATCH) as $chunk) {
            $this->connection->executeStatement(
                'UPDATE `s25_guard25_file_baseline` SET `content_checked_sha256` = `current_sha256` WHERE `path_hash` IN (:hashes)',
                ['hashes' => $chunk],
                ['hashes' => ArrayParameterType::STRING]
            );
        }
    }

    /**
     * Fingerprints of installed extensions' JS sources; compiled public JS must be one of these.
     *
     * @return array<string, true>
     */
    public function extensionJsSourceHashes(): array
    {
        $hashes = $this->connection->fetchFirstColumn(
            'SELECT DISTINCT `current_sha256` FROM `s25_guard25_file_baseline`
             WHERE `missing` = 0 AND `path` LIKE :js AND (`path` LIKE :dist OR `path` LIKE :public)',
            ['js' => '%.js', 'dist' => '%/Resources/app/storefront/dist/%', 'public' => '%/Resources/public/%']
        );

        return array_fill_keys(array_map('strval', $hashes), true);
    }

    /** @return array<string, string> */
    public function cloudCheckDueFiles(int $limit): array
    {
        /** @var array<string, string> $rows */
        $rows = $this->connection->fetchAllKeyValue(
            'SELECT `path`, `current_sha256` FROM `s25_guard25_file_baseline`
             WHERE `missing` = 0 AND `current_sha256` IS NOT NULL
               AND (`cloud_checked_sha256` IS NULL OR `cloud_checked_sha256` <> `current_sha256`)
             ORDER BY COALESCE(`updated_at`, `created_at`) DESC
             LIMIT ' . $limit
        );

        return $rows;
    }

    /** @param list<string> $sha256s */
    public function markCloudChecked(array $sha256s): void
    {
        foreach (array_chunk($sha256s, self::BATCH) as $chunk) {
            $this->connection->executeStatement(
                'UPDATE `s25_guard25_file_baseline` SET `cloud_checked_sha256` = `current_sha256` WHERE `current_sha256` IN (:hashes)',
                ['hashes' => $chunk],
                ['hashes' => ArrayParameterType::STRING]
            );
        }
    }

    /**
     * Current fingerprint of a watched file, null when unknown or deleted.
     *
     * @param list<string> $pathHashes
     *
     * @return array<string, array{current_sha256: ?string, missing: int|string}> keyed by path hash
     */
    public function currentState(array $pathHashes): array
    {
        if ($pathHashes === []) {
            return [];
        }

        /** @var array<string, array{current_sha256: ?string, missing: int|string}> $rows */
        $rows = $this->connection->fetchAllAssociativeIndexed(
            'SELECT `path_hash`, `current_sha256`, `missing` FROM `s25_guard25_file_baseline` WHERE `path_hash` IN (:hashes)',
            ['hashes' => $pathHashes],
            ['hashes' => ArrayParameterType::STRING]
        );

        return $rows;
    }

    public static function pathHash(string $path): string
    {
        return hash('sha256', $path);
    }
}
