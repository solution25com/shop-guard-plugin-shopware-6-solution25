<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Defaults;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Messenger\Stamp\DelayStamp;

final class ScanService
{
    public const MODE_FULL = 'full';
    public const MODE_QUICK = 'quick';
    public const MODE_SINGLE = 'single';

    public const STAGE_ORDER = ['server', 'files', 'public', 'malware', 'cloud', 'content', 'passwords', 'vulnerabilities', 'users'];

    private const STAGE_NEEDS = ['malware' => ['files'], 'cloud' => ['files']];

    public const STAGE_FEATURES = [
        'server' => Feature::SECURITY_SCAN, 'files' => Feature::MALWARE_SCAN, 'public' => Feature::MALWARE_SCAN,
        'malware' => Feature::MALWARE_SCAN, 'cloud' => Feature::CLOUD_CHECK, 'content' => Feature::SECURITY_SCAN,
        'passwords' => Feature::SECURITY_SCAN, 'vulnerabilities' => Feature::VULNERABILITY_ALERTS, 'users' => Feature::SECURITY_SCAN,
    ];
    public const NOT_IN_PLAN = 'not in your plan';

    private const PARTIAL_TYPES = ['customer_obvious_password', 'customer_legacy_hash'];

    private const STALE_AFTER = '-6 hours';

    private const START_LOCK = 's25_guard25_scan_start';

    /** @var array<string, ScanStageInterface> */
    private array $stages = [];

    /** @param iterable<ScanStageInterface> $stages */
    public function __construct(
        private readonly Connection $connection,
        private readonly IssueStore $issueStore,
        private readonly MessageBusInterface $messageBus,
        private readonly LoggerInterface $securityLogger,
        private readonly LoggerInterface $logger,
        iterable $stages,
        private readonly ?Entitlements $entitlements = null,
    ) {
        foreach ($stages as $stage) {
            $this->stages[$stage::getName()] = $stage;
        }
    }

    public function stageAllowed(string $name): bool
    {
        return $this->entitlements === null || $this->entitlements->allows(self::STAGE_FEATURES[$name] ?? Feature::SECURITY_SCAN);
    }

    public static function isStage(string $name): bool
    {
        return \in_array($name, self::STAGE_ORDER, true);
    }

    /**
     * @param string|null $onlyStage
     * @return array{id: string, alreadyRunning: bool, firstStep: ?ScanStep}
     */
    public function start(string $mode, string $trigger, ?string $userId = null, ?string $onlyStage = null): array
    {
        if ((int) $this->connection->fetchOne('SELECT GET_LOCK(:name, :timeout)', ['name' => self::START_LOCK, 'timeout' => 5]) !== 1) {
            throw new \RuntimeException('Another security scan is being started; try again.');
        }
        try {
            return $this->startLocked($mode, $trigger, $userId, $onlyStage);
        } finally {
            $this->connection->fetchOne('SELECT RELEASE_LOCK(:name)', ['name' => self::START_LOCK]);
        }
    }

    /** @return array{id: string, alreadyRunning: bool, firstStep: ?ScanStep} */
    private function startLocked(string $mode, string $trigger, ?string $userId, ?string $onlyStage): array
    {
        $running = $this->connection->fetchAssociative(
            'SELECT LOWER(HEX(`id`)) AS `id`, `started_at` FROM `s25_guard25_scan` WHERE `status` = :running ORDER BY `started_at` DESC LIMIT 1',
            ['running' => 'running']
        );
        if ($running !== false) {
            $stale = new \DateTimeImmutable($running['started_at'], new \DateTimeZone('UTC')) < new \DateTimeImmutable(self::STALE_AFTER, new \DateTimeZone('UTC'));
            if (!$stale) {
                return ['id' => $running['id'], 'alreadyRunning' => true, 'firstStep' => null];
            }

            $this->connection->executeStatement(
                'UPDATE `s25_guard25_scan` SET `status` = :failed, `finished_at` = :now WHERE `id` = :id',
                ['failed' => 'failed', 'now' => IssueStore::now(), 'id' => Uuid::fromHexToBytes($running['id'])]
            );
        }

        $selected = $onlyStage !== null ? [$onlyStage, ...(self::STAGE_NEEDS[$onlyStage] ?? [])] : null;
        $previous = $selected !== null ? ($this->getLatestScan()['stages'] ?? []) : [];

        $stages = [];
        foreach (self::STAGE_ORDER as $name) {
            if ($selected !== null && !\in_array($name, $selected, true)) {
                $last = $previous[$name] ?? null;
                $stages[$name] = $last !== null && !\in_array($last['status'] ?? null, ['pending', 'running'], true)
                    ? ['carried' => true, 'complete' => false] + $last
                    : ['status' => 'skipped', 'note' => 'not part of this scan', 'issues' => 0];
                continue;
            }
            if (!$this->stageAllowed($name)) {
                $stages[$name] = ['status' => 'skipped', 'note' => self::NOT_IN_PLAN, 'issues' => 0];
                continue;
            }
            $runs = isset($this->stages[$name]) && ($selected !== null || $this->stages[$name]->runsIn($mode));
            $stages[$name] = ['status' => $runs ? 'pending' : 'skipped', 'note' => $runs ? null : 'not part of this scan', 'issues' => 0];
        }
        $mode = $selected !== null ? self::MODE_SINGLE : $mode;

        $id = Uuid::randomHex();
        $now = IssueStore::now();
        $this->connection->insert('s25_guard25_scan', [
            'id' => Uuid::fromHexToBytes($id),
            'mode' => $mode,
            'trigger_source' => $trigger,
            'status' => 'running',
            'stages' => json_encode($stages, \JSON_THROW_ON_ERROR),
            'started_by' => $userId !== null ? Uuid::fromHexToBytes($userId) : null,
            'started_at' => $now,
            'created_at' => $now,
        ]);

        $first = $this->nextPendingStage($stages);

        return ['id' => $id, 'alreadyRunning' => false, 'firstStep' => $first !== null ? new ScanStep($id, $first) : $this->finish($id)];
    }

    public function dispatch(ScanStep $step): void
    {
        $stamps = $step->delaySeconds > 0 ? [new DelayStamp($step->delaySeconds * 1000)] : [];
        $this->messageBus->dispatch($step, $stamps);
    }

    public function execute(ScanStep $step): ?ScanStep
    {
        $scan = $this->loadScan($step->scanId);
        if ($scan === null || $scan['status'] !== 'running' || !isset($this->stages[$step->stage])) {
            return null;
        }

        $stages = $scan['stages'];
        if ($stages[$step->stage]['status'] === 'pending') {
            $stages[$step->stage]['status'] = 'running';
            $stages[$step->stage]['startedAt'] = IssueStore::now();
            $this->saveStages($step->scanId, $stages);
        }

        try {
            $result = $this->stageAllowed($step->stage)
                ? $this->stages[$step->stage]->run(new ScanRun($step->scanId, $scan['mode'], $step->cursor, $step->stage, $this->issueStore))
                : StageResult::skipped(self::NOT_IN_PLAN);
        } catch (\Throwable $exception) {
            $this->logger->error('Security scan stage failed.', ['stage' => $step->stage, 'exception' => $exception]);
            $result = StageResult::failed(mb_substr($exception->getMessage(), 0, 300));
        }

        if (!$result->done) {
            return new ScanStep($step->scanId, $step->stage, $result->cursor ?? [], $result->delaySeconds);
        }

        $issues = $this->issueStore->countForStage($step->scanId, $step->stage);
        $stages[$step->stage] = [
            'status' => match ($result->outcome) {
                'skipped' => 'skipped',
                'failed' => 'failed',
                default => $issues > 0 ? 'issues' : 'ok',
            },
            'note' => $result->note,
            'issues' => $issues,
            'complete' => $result->complete,
            'startedAt' => $stages[$step->stage]['startedAt'] ?? null,
            'finishedAt' => IssueStore::now(),
        ];
        $this->saveStages($step->scanId, $stages);

        $next = $this->nextPendingStage($stages);

        return $next !== null ? new ScanStep($step->scanId, $next) : $this->finish($step->scanId);
    }

    /** @return array<string, mixed>|null */
    public function getLatestScan(): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT LOWER(HEX(`id`)) AS `id`, `mode`, `trigger_source`, `status`, `stages`, `issue_counts`, `started_at`, `finished_at`
             FROM `s25_guard25_scan` ORDER BY `started_at` DESC LIMIT 1'
        );
        if ($row === false) {
            return null;
        }

        $row['stages'] = json_decode((string) $row['stages'], true);
        $row['issue_counts'] = $row['issue_counts'] !== null ? json_decode((string) $row['issue_counts'], true) : null;

        return $row;
    }

    public function purgeOldScans(string $before): void
    {
        $this->connection->executeStatement(
            'DELETE FROM `s25_guard25_scan` WHERE `started_at` < :before AND `status` <> :running',
            ['before' => $before, 'running' => 'running']
        );
    }

    private function finish(string $scanId): ?ScanStep
    {
        $scan = $this->loadScan($scanId);
        if ($scan === null) {
            return null;
        }

        $completeStages = [];
        foreach ($scan['stages'] as $name => $stage) {
            if (\in_array($stage['status'], ['ok', 'issues'], true) && ($stage['complete'] ?? false)) {
                $completeStages[] = $name;
            }
        }
        $this->issueStore->resolveNotReported($scanId, $completeStages, self::PARTIAL_TYPES);

        $counts = $this->issueStore->openCounts();
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_scan` SET `status` = :finished, `finished_at` = :now, `issue_counts` = :counts, `updated_at` = :now WHERE `id` = :id',
            ['finished' => 'finished', 'now' => IssueStore::now(), 'counts' => json_encode($counts, \JSON_THROW_ON_ERROR), 'id' => Uuid::fromHexToBytes($scanId)]
        );

        $this->sendSummary($scan['started_at'], $counts);

        return null;
    }

    /** @param array<string, int> $openCounts */
    private function sendSummary(string $startedAt, array $openCounts): void
    {
        $new = $this->issueStore->newSevereSince($startedAt);
        if ($new === []) {
            return;
        }

        $this->securityLogger->warning('Security scan found new problems', [
            'event' => 'scan.new_findings',
            'count' => (string) \count($new),
            'severity' => \in_array('critical', array_column($new, 'severity'), true) ? 'critical' : 'high',
            'result' => \sprintf('%d critical, %d high, %d medium, %d low open', $openCounts['critical'] ?? 0, $openCounts['high'] ?? 0, $openCounts['medium'] ?? 0, $openCounts['low'] ?? 0),
            'changes' => implode(' | ', array_map(static fn (array $issue): string => strtoupper($issue['severity']) . ': ' . $issue['title']
                . ($issue['subject_label'] !== null ? ' (' . $issue['subject_label'] . ')' : ''), \array_slice($new, 0, 20))),
        ]);
    }

    /** @param array<string, array<string, mixed>> $stages */
    private function nextPendingStage(array $stages): ?string
    {
        foreach (self::STAGE_ORDER as $name) {
            if (($stages[$name]['status'] ?? null) === 'pending') {
                return $name;
            }
        }

        return null;
    }

    /** @return array{mode: string, status: string, stages: array<string, array<string, mixed>>, started_at: string}|null */
    private function loadScan(string $scanId): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT `mode`, `status`, `stages`, `started_at` FROM `s25_guard25_scan` WHERE `id` = :id',
            ['id' => Uuid::fromHexToBytes($scanId)]
        );
        if ($row === false) {
            return null;
        }

        $row['stages'] = json_decode((string) $row['stages'], true);

        /** @var array{mode: string, status: string, stages: array<string, array<string, mixed>>, started_at: string} $row */
        return $row;
    }

    /** @param array<string, array<string, mixed>> $stages */
    private function saveStages(string $scanId, array $stages): void
    {
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_scan` SET `stages` = :stages, `updated_at` = :now WHERE `id` = :id',
            ['stages' => json_encode($stages, \JSON_THROW_ON_ERROR), 'now' => (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(Defaults::STORAGE_DATE_TIME_FORMAT), 'id' => Uuid::fromHexToBytes($scanId)]
        );
    }
}
