<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner\Stage;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Solu1Guard25\Scanner\CloudThreatClient;
use Solu1Guard25\Scanner\FileBaseline;
use Solu1Guard25\Scanner\FileScope;
use Solu1Guard25\Scanner\IssueStore;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\StageResult;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class CloudThreatStage implements ScanStageInterface
{
    private const SUSPICIOUS_TYPES = ['malware_signature', 'php_in_forbidden_location', 'js_unknown', 'cloud_malicious', 'cloud_suspicious'];
    private const BATCHES_PER_STEP = 4;
    private const RETRY_DELAY_SECONDS = 65;
    private const MAX_CANDIDATES = 2000;

    public function __construct(
        private readonly Connection $connection,
        private readonly FileBaseline $baseline,
        private readonly CloudThreatClient $client,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getName(): string
    {
        return 'cloud';
    }

    public function runsIn(string $mode): bool
    {
        return true;
    }

    public function run(ScanRun $run): StageResult
    {
        if (!$this->entitlements->allows(Feature::CLOUD_CHECK)) {
            return StageResult::skipped('Not in your plan');
        }

        $since = (string) ($run->cursor['since'] ?? IssueStore::now());
        $candidates = $this->candidates();
        $cache = $this->cachedVerdicts(array_keys($candidates));

        $pending = [];
        $judged = [];
        foreach ($candidates as $sha => $paths) {
            $cached = $cache[$sha] ?? null;
            if ($cached !== null && $this->isFresh($cached)) {
                $this->reportVerdict($run, $sha, $paths, (int) $cached['malicious'], (int) $cached['suspicious']);
                $judged[] = $sha;
            } else {
                $pending[] = $sha;
            }
        }
        $this->baseline->markCloudChecked($judged);

        if ($pending === []) {
            return StageResult::done($this->summary($since, \count($candidates)));
        }

        $round = (int) ($run->cursor['round'] ?? 0) + 1;
        $perStep = CloudThreatClient::BATCH_SIZE * self::BATCHES_PER_STEP;
        if ($round > (int) ceil(\count($candidates) / $perStep) + 3) {
            return StageResult::done(\sprintf('%d files could not be checked yet; the next scan continues', \count($pending)), complete: false);
        }

        $deferred = 0;
        $checked = 0;
        foreach (array_chunk(\array_slice($pending, 0, $perStep), CloudThreatClient::BATCH_SIZE) as $batch) {
            $response = $this->client->check($batch);
            $judged = [];
            foreach ($response['results'] as $sha => $result) {
                if ($result['verdict'] === CloudThreatClient::VERDICT_PENDING) {
                    ++$deferred;
                    continue;
                }
                $this->cache($sha, $result);
                $this->reportVerdict($run, $sha, $candidates[$sha] ?? [], $result['malicious'], $result['suspicious']);
                $judged[] = $sha;
            }
            $this->baseline->markCloudChecked($judged);
            $checked += \count($judged);

            if ($response['status'] === CloudThreatClient::STATUS_UNLICENSED) {
                return StageResult::done('guard25 license inactive or license service unreachable; files were not checked', complete: false);
            }
            if ($response['status'] === CloudThreatClient::STATUS_QUOTA) {
                return StageResult::done(\sprintf('Monthly check volume used up; %d files will be checked later', \count($pending) - $checked), complete: false);
            }
            if ($response['status'] === CloudThreatClient::STATUS_ERROR) {
                return StageResult::continue(['round' => $round, 'since' => $since], self::RETRY_DELAY_SECONDS);
            }
        }

        return StageResult::continue(['round' => $round, 'since' => $since], $deferred > 0 ? self::RETRY_DELAY_SECONDS : 0);
    }

    private function summary(string $since, int $candidates): string
    {
        $checked = (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM `s25_guard25_threat_cache` WHERE `checked_at` >= :since',
            ['since' => $since]
        );

        return \sprintf('%d files checked, %d files re-checked', $checked, $candidates);
    }

    /**
     * @param list<string> $paths
     */
    private function reportVerdict(ScanRun $run, string $sha, array $paths, int $malicious, int $suspicious): void
    {
        if ($malicious === 0 && $suspicious === 0) {
            return;
        }

        foreach ($paths as $path) {
            $run->report(
                $malicious > 0 ? 'cloud_malicious' : 'cloud_suspicious',
                $malicious > 0 ? 'critical' : 'medium',
                $malicious > 0
                    ? \sprintf('Cloud threat check: %d security engines flag this file as malicious', $malicious)
                    : \sprintf('Cloud threat check: %d security engines flag this file as suspicious', $suspicious),
                'file',
                hash('sha256', $path),
                $path,
                ['sha256' => $sha, 'malicious' => $malicious, 'suspicious' => $suspicious]
            );
        }
    }

    /**
     * @return array<string, list<string>> sha256 => paths
     */
    private function candidates(): array
    {
        $candidates = [];
        foreach ($this->baseline->cloudCheckDueFiles(self::MAX_CANDIDATES) as $path => $sha) {
            $candidates[$sha][] = (string) $path;
        }

        $rows = $this->connection->fetchAllAssociative(
            'SELECT `subject_id`, `subject_label`, JSON_UNQUOTE(JSON_EXTRACT(`details`, \'$.sha256\')) AS `sha256` FROM `s25_guard25_scan_issue`
             WHERE `status` IN (:statuses) AND `type` IN (:types) AND `subject_type` = :file LIMIT ' . self::MAX_CANDIDATES,
            ['statuses' => [IssueStore::STATUS_OPEN, IssueStore::STATUS_IGNORED], 'types' => self::SUSPICIOUS_TYPES, 'file' => 'file'],
            ['statuses' => ArrayParameterType::STRING, 'types' => ArrayParameterType::STRING]
        );
        $state = $this->baseline->currentState(array_values(array_unique(array_map(static fn (array $row): string => (string) $row['subject_id'], $rows))));
        foreach ($rows as $row) {
            $current = $state[(string) $row['subject_id']] ?? null;
            if ($current === null && FileScope::isWatched((string) $row['subject_label'])) {
                continue;
            }
            if ($current !== null && ((int) $current['missing'] === 1 || $current['current_sha256'] === null)) {
                continue;
            }
            $sha = (string) ($current['current_sha256'] ?? $row['sha256']);
            if (preg_match('/^[a-f0-9]{64}$/', $sha) === 1 && !\in_array($row['subject_label'], $candidates[$sha] ?? [], true)) {
                $candidates[$sha][] = (string) $row['subject_label'];
            }
        }

        return $candidates;
    }

    /**
     * @param list<string> $hashes
     *
     * @return array<string, array{verdict: string, malicious: int|string, suspicious: int|string, checked_at: string}>
     */
    private function cachedVerdicts(array $hashes): array
    {
        if ($hashes === []) {
            return [];
        }

        /** @var array<string, array{verdict: string, malicious: int|string, suspicious: int|string, checked_at: string}> $rows */
        $rows = $this->connection->fetchAllAssociativeIndexed(
            'SELECT `sha256`, `verdict`, `malicious`, `suspicious`, `checked_at` FROM `s25_guard25_threat_cache` WHERE `sha256` IN (:hashes)',
            ['hashes' => $hashes],
            ['hashes' => ArrayParameterType::STRING]
        );

        return $rows;
    }

    /** @param array{verdict: string, checked_at: string} $cached */
    private function isFresh(array $cached): bool
    {
        $maxAge = $cached['verdict'] === CloudThreatClient::VERDICT_UNKNOWN ? '-2 days' : '-7 days';

        return new \DateTimeImmutable($cached['checked_at'], new \DateTimeZone('UTC')) > new \DateTimeImmutable($maxAge, new \DateTimeZone('UTC'));
    }

    /** @param array{verdict: string, malicious: int, suspicious: int} $result */
    private function cache(string $sha, array $result): void
    {
        $now = IssueStore::now();
        $this->connection->executeStatement(
            'INSERT INTO `s25_guard25_threat_cache` (`sha256`, `verdict`, `malicious`, `suspicious`, `checked_at`, `created_at`)
             VALUES (:sha, :verdict, :malicious, :suspicious, :now, :now)
             ON DUPLICATE KEY UPDATE `verdict` = VALUES(`verdict`), `malicious` = VALUES(`malicious`),
                `suspicious` = VALUES(`suspicious`), `checked_at` = VALUES(`checked_at`), `updated_at` = VALUES(`created_at`)',
            ['sha' => $sha, 'verdict' => $result['verdict'], 'malicious' => $result['malicious'], 'suspicious' => $result['suspicious'], 'now' => $now]
        );
    }
}
