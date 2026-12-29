<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Monitoring\SecurityState;

final class OffsiteLogForwarder
{
    public const STATE_KEY = 'offsite_log';
    public const GENERATION_KEY = 'offsite_log_generation';
    public const BATCH = 200;
    public const SETTING = OffsiteLogPolicy::SETTING;
    public const NOT_QUEUED = 0;
    public const PENDING = 1;
    public const SENT = 2;
    public const FAILED = 3;
    public const TOO_LARGE = 'payload_too_large';
    private const PATH = '/v1/activity';
    private const GENERATION_PATTERN = '/^[A-Za-z0-9_-]{1,64}$/D';
    private const MAX_BATCHES = 10;
    private const MAX_CONTEXT_KEYS = 32;
    private const MAX_VALUE_LENGTH = 2000;
    private const MAX_BYTES = 524288;
    private const MAX_REASON_LENGTH = 100;

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly Entitlements $entitlements,
        private readonly SecurityState $state,
        private readonly Connection $connection,
        private readonly OffsiteLogPolicy $policy,
        private readonly ?LoggerInterface $securityLogger = null,
    ) {
    }

    public function enabled(): bool
    {
        return $this->policy->enabled();
    }

    public function markFinalFlush(int $auditId): void
    {
        if ($auditId <= 0 || !$this->entitlements->allows(Feature::OFFSITE_LOG)) {
            return;
        }
        $this->connection->executeStatement(
            'UPDATE `s25_guard25_audit` SET `offsite_state` = :pending WHERE `id` = :id AND `offsite_state` = :none',
            ['pending' => self::PENDING, 'id' => $auditId, 'none' => self::NOT_QUEUED],
        );
        $state = $this->stateValue();
        $state['flushUntil'] = max($auditId, \is_int($state['flushUntil'] ?? null) ? $state['flushUntil'] : 0);
        $this->state->set(self::STATE_KEY, $state);
    }

    public function forward(): int
    {
        if (!$this->entitlements->allows(Feature::OFFSITE_LOG)) {
            return 0;
        }
        $state = $this->stateValue();
        $state['lastError'] = null;
        $enabled = $this->enabled();
        $flushUntil = \is_int($state['flushUntil'] ?? null) ? $state['flushUntil'] : null;
        if (!$enabled && $flushUntil === null) {
            return 0;
        }
        $limit = $enabled ? \PHP_INT_MAX : $flushUntil;
        $state['lastAttemptAt'] = time();
        unset($state['cursor'], $state['gaps']);
        $log = $this->generation();
        $tally = ['sent' => 0, 'failed' => 0, 'reasons' => []];
        $after = 0;
        for ($batch = 0; $batch < self::MAX_BATCHES && $state['lastError'] === null; ++$batch) {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT `id`, `event`, `occurred_at`, `context` FROM `s25_guard25_audit`
                 WHERE `offsite_state` = :pending AND `id` > :after AND `id` <= :until ORDER BY `id` ASC LIMIT ' . self::BATCH,
                ['pending' => self::PENDING, 'after' => $after, 'until' => $limit],
            );
            if ($rows === []) {
                $state['lastSyncAt'] = time();
                break;
            }
            foreach (self::chunks($rows) as $chunk) {
                if (!$this->send($chunk, $log, $state, $tally)) {
                    break;
                }
            }
            $after = (int) $rows[\count($rows) - 1]['id'];
            if (\count($rows) < self::BATCH && $state['lastError'] === null) {
                $state['lastSyncAt'] = time();
                break;
            }
        }
        if ($enabled || !$this->pendingUpTo($flushUntil ?? 0)) {
            unset($state['flushUntil']);
        }
        $state['forwarded'] = (int) ($state['forwarded'] ?? 0) + $tally['sent'];
        $this->state->set(self::STATE_KEY, $state);
        if ($tally['failed'] > 0) {
            $this->auditRejected($tally['failed'], array_keys($tally['reasons']));
        }

        return $tally['sent'];
    }

    public function due(int $seconds): bool
    {
        if (!$this->entitlements->allows(Feature::OFFSITE_LOG)) {
            return false;
        }
        if (!$this->enabled()) {
            return \is_int($this->stateValue()['flushUntil'] ?? null);
        }

        return time() - (int) ($this->stateValue()['lastAttemptAt'] ?? 0) >= $seconds;
    }

    public function failedCount(): ?int
    {
        try {
            return (int) $this->connection->fetchOne(
                'SELECT COUNT(*) FROM `s25_guard25_audit` WHERE `offsite_state` = :failed',
                ['failed' => self::FAILED],
            );
        } catch (\Throwable) {
            return null;
        }
    }

    public function generation(): string
    {
        $stored = $this->state->get(self::GENERATION_KEY);
        if (\is_string($stored) && preg_match(self::GENERATION_PATTERN, $stored) === 1) {
            return $stored;
        }
        $created = $this->state->setIfMissing(self::GENERATION_KEY, bin2hex(random_bytes(16)));
        if (\is_string($created) && preg_match(self::GENERATION_PATTERN, $created) === 1) {
            return $created;
        }
        $fresh = bin2hex(random_bytes(16));
        $this->state->set(self::GENERATION_KEY, $fresh);

        return $fresh;
    }

    /** @return array<string, mixed> */
    public function stateValue(): array
    {
        try {
            $value = $this->state->get(self::STATE_KEY);
        } catch (\Throwable) {
            return [];
        }

        return \is_array($value) ? $value : [];
    }

    /**
     * @param list<array<string, mixed>> $rows
     * @param array<string, mixed> $state
     * @param array{sent: int, failed: int, reasons: array<string, true>} $tally
     */
    private function send(array $rows, string $log, array &$state, array &$tally): bool
    {
        $events = array_map(self::event(...), $rows);
        $response = $this->cloud->call(self::PATH, ['log' => $log, 'events' => $events], 15, 30);
        if ($response['status'] === 413) {
            if (\count($rows) === 1) {
                $this->markFailed([(int) $rows[0]['id'] => self::TOO_LARGE], $tally);

                return true;
            }
            $half = intdiv(\count($rows) + 1, 2);

            return $this->send(\array_slice($rows, 0, $half), $log, $state, $tally)
                && $this->send(\array_slice($rows, $half), $log, $state, $tally);
        }
        if ($response['outcome'] !== CloudClient::OK) {
            $state['lastError'] = $response['outcome'];

            return false;
        }
        $offered = array_fill_keys(array_column($events, 'id'), true);
        $body = $response['body'];
        if (\array_key_exists('received', $body)) {
            if (!\is_array($body['received'])) {
                $state['lastError'] = CloudClient::ERROR;

                return false;
            }
            $received = array_values(array_unique(array_filter($body['received'], static fn (mixed $id): bool => \is_int($id) && isset($offered[$id]))));
            $rejected = [];
            foreach (\is_array($body['rejected'] ?? null) ? $body['rejected'] : [] as $entry) {
                $id = \is_array($entry) ? ($entry['id'] ?? null) : null;
                if (\is_int($id) && isset($offered[$id]) && !\in_array($id, $received, true)) {
                    $rejected[$id] = self::reason($entry['reason'] ?? null);
                }
            }
            $this->markSent($received, $rows, $state, $tally);
            $this->markFailed($rejected, $tally);
            $state['lastSyncAt'] = time();

            return true;
        }
        $lastId = $body['lastId'] ?? null;
        if (!\is_int($lastId) || $lastId < max(array_keys($offered))) {
            $state['lastError'] = CloudClient::ERROR;

            return false;
        }
        $this->markSent(array_keys($offered), $rows, $state, $tally);
        $state['lastSyncAt'] = time();

        return true;
    }

    /**
     * @param list<int> $ids
     * @param list<array<string, mixed>> $rows
     * @param array<string, mixed> $state
     * @param array{sent: int, failed: int, reasons: array<string, true>} $tally
     */
    private function markSent(array $ids, array $rows, array &$state, array &$tally): void
    {
        if ($ids === []) {
            return;
        }
        $tally['sent'] += $this->connection->executeStatement(
            'UPDATE `s25_guard25_audit` SET `offsite_state` = :sent, `offsite_error` = NULL WHERE `id` IN (:ids) AND `offsite_state` = :pending',
            ['sent' => self::SENT, 'ids' => $ids, 'pending' => self::PENDING],
            ['ids' => ArrayParameterType::INTEGER],
        );
        $confirmed = array_fill_keys($ids, true);
        foreach ($rows as $row) {
            if (isset($confirmed[(int) $row['id']])) {
                $state['lastEventAt'] = (string) $row['occurred_at'];
            }
        }
    }

    /**
     * @param array<int, string> $rejected
     * @param array{sent: int, failed: int, reasons: array<string, true>} $tally
     */
    private function markFailed(array $rejected, array &$tally): void
    {
        $byReason = [];
        foreach ($rejected as $id => $reason) {
            $byReason[$reason][] = $id;
        }
        foreach ($byReason as $reason => $ids) {
            $changed = $this->connection->executeStatement(
                'UPDATE `s25_guard25_audit` SET `offsite_state` = :failed, `offsite_error` = :reason WHERE `id` IN (:ids) AND `offsite_state` = :pending',
                ['failed' => self::FAILED, 'reason' => (string) $reason, 'ids' => $ids, 'pending' => self::PENDING],
                ['ids' => ArrayParameterType::INTEGER],
            );
            if ($changed > 0) {
                $tally['failed'] += $changed;
                $tally['reasons'][(string) $reason] = true;
            }
        }
    }

    private function pendingUpTo(int $id): bool
    {
        return $this->connection->fetchOne(
            'SELECT 1 FROM `s25_guard25_audit` WHERE `offsite_state` = :pending AND `id` <= :id LIMIT 1',
            ['pending' => self::PENDING, 'id' => $id],
        ) !== false;
    }

    /** @param list<string> $reasons */
    private function auditRejected(int $count, array $reasons): void
    {
        if ($this->securityLogger === null) {
            return;
        }
        try {
            $this->securityLogger->warning('Off-site activity log entries rejected', [
                'event' => 'cloud.offsite_log_rejected',
                'count' => (string) $count,
                'result' => mb_substr(implode(', ', $reasons), 0, 200),
            ]);
        } catch (\Throwable) {
        }
    }

    /**
     * @param list<array<string, mixed>> $rows
     *
     * @return list<list<array<string, mixed>>>
     */
    private static function chunks(array $rows): array
    {
        $chunks = [];
        $chunk = [];
        $bytes = 0;
        foreach ($rows as $row) {
            $size = \strlen((string) json_encode(self::event($row))) + 1;
            if ($chunk !== [] && $bytes + $size > self::MAX_BYTES) {
                $chunks[] = $chunk;
                $chunk = [];
                $bytes = 0;
            }
            $chunk[] = $row;
            $bytes += $size;
        }
        if ($chunk !== []) {
            $chunks[] = $chunk;
        }

        return $chunks;
    }

    private static function reason(mixed $reason): string
    {
        $text = \is_string($reason) ? trim((string) preg_replace('/[^\x20-\x7E]/', '', $reason)) : '';

        return $text === '' ? 'rejected' : substr($text, 0, self::MAX_REASON_LENGTH);
    }

    /**
     * @param array<string, mixed> $row
     *
     * @return array{id: int, event: string, occurredAt: string, context: array<string, string>|\stdClass}
     */
    private static function event(array $row): array
    {
        $decoded = json_decode((string) $row['context'], true);
        $context = [];
        foreach (\is_array($decoded) ? $decoded : [] as $key => $value) {
            if (\count($context) >= self::MAX_CONTEXT_KEYS) {
                break;
            }
            if (\is_string($key) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $key) === 1 && \is_scalar($value)) {
                $context[$key] = mb_substr((string) $value, 0, self::MAX_VALUE_LENGTH);
            }
        }
        $event = substr((string) preg_replace('/[^a-z0-9_.]/', '_', strtolower((string) $row['event'])), 0, 100);

        return [
            'id' => (int) $row['id'],
            'event' => $event === '' ? 'unknown' : $event,
            'occurredAt' => (new \DateTimeImmutable((string) $row['occurred_at'], new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z'),
            'context' => $context === [] ? new \stdClass() : $context,
        ];
    }
}
