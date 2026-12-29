<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Psr\Log\LoggerInterface;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class CloudAlertDelivery
{
    public const PATH = '/v1/alerts';
    public const BATCH = 50;
    public const EVENT = 'notification.cloud_fallback';
    public const COOLDOWN_MINUTES = 0;
    public const MAX_AGE_SECONDS = 6600;
    private const MAX_LINES = 80;
    private const MAX_LINE_LENGTH = 1000;
    private const MAX_SUBJECT_LENGTH = 200;
    private const REASONS = [
        'feature_not_in_plan' => 'Email alerts are not in the plan of the guard25 cloud license; delivered with the Shopware mailer instead.',
        'license_inactive' => 'The guard25 license is inactive or disconnected; delivered with the Shopware mailer instead.',
        'rejected' => 'The guard25 cloud rejected the alert; delivered with the Shopware mailer instead.',
        'delivery_failed' => 'The guard25 cloud could not be reached after the last attempt; delivered with the Shopware mailer instead.',
        'expired' => 'The alert waited too long for the guard25 cloud; delivered with the Shopware mailer instead.',
    ];

    public function __construct(
        private readonly Connection $connection,
        private readonly CloudClient $cloud,
        private readonly Entitlements $entitlements,
        private readonly RecipientResolver $recipients,
        private readonly LoggerInterface $audit,
    ) {
    }

    /** @return array{cloud: int, fallback: int, retry: int} */
    public function deliverDue(int $limit, ?string $onlyType = null, ?int $onlyId = null): array
    {
        $result = ['cloud' => 0, 'fallback' => 0, 'retry' => 0];
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $time = $now->format('Y-m-d H:i:s.v');
        $sql = "SELECT id FROM s25_guard25_notification WHERE status = 'pending' AND channel = :channel AND next_attempt_at <= :now";
        $params = ['channel' => NotificationService::CHANNEL_CLOUD, 'now' => $time];
        if ($onlyType !== null) {
            $sql .= ' AND type = :type';
            $params['type'] = $onlyType;
        }
        if ($onlyId !== null) {
            $sql .= ' AND id = :id';
            $params['id'] = $onlyId;
        }
        $ids = $this->connection->fetchFirstColumn($sql . ' ORDER BY id LIMIT ' . max(1, min(500, $limit)), $params);
        $rows = [];
        foreach ($ids as $id) {
            $claimed = $this->connection->executeStatement(
                "UPDATE s25_guard25_notification SET status = 'sending', attempts = attempts + 1, last_attempt_at = :now WHERE id = :id AND status = 'pending'",
                ['id' => $id, 'now' => $time]
            );
            if ($claimed !== 1) {
                continue;
            }
            $row = $this->connection->fetchAssociative(
                'SELECT n.id, n.type, n.severity, n.subject, n.body_text, n.attempts, n.created_at, a.event
                 FROM s25_guard25_notification n LEFT JOIN s25_guard25_audit a ON a.id = n.audit_id WHERE n.id = :id',
                ['id' => $id]
            );
            if ($row !== false) {
                $rows[] = $row;
            }
        }
        if ($rows === []) {
            return $result;
        }
        $fallback = [];
        $fresh = [];
        $oldest = $now->getTimestamp() - self::MAX_AGE_SECONDS;
        foreach ($rows as $row) {
            if ((new \DateTimeImmutable((string) $row['created_at'], new \DateTimeZone('UTC')))->getTimestamp() < $oldest) {
                $fallback['expired'][] = $row;
            } else {
                $fresh[] = $row;
            }
        }
        if ($fresh !== [] && !$this->entitlements->allows(Feature::EMAIL_ALERTS)) {
            $reason = $this->entitlements->active() ? 'feature_not_in_plan' : 'license_inactive';
            $fallback[$reason] = [...($fallback[$reason] ?? []), ...$fresh];
            $fresh = [];
        }
        foreach (array_chunk($fresh, self::BATCH) as $batch) {
            $response = $this->send($batch);
            $reason = match (true) {
                $response['outcome'] === CloudClient::OK => null,
                $response['outcome'] === CloudClient::NOT_IN_PLAN => 'feature_not_in_plan',
                $response['outcome'] === CloudClient::UNLICENSED => 'license_inactive',
                \in_array($response['status'], [400, 413], true) => 'rejected',
                default => 'retry',
            };
            if ($reason === null) {
                foreach ($batch as $row) {
                    $this->finish((int) $row['id'], 'sent', null);
                }
                $result['cloud'] += \count($batch);
                continue;
            }
            if ($reason !== 'retry') {
                $fallback[$reason] = [...($fallback[$reason] ?? []), ...$batch];
                continue;
            }
            $error = 'guard25 cloud: ' . $response['outcome'] . ($response['status'] > 0 ? ' (HTTP ' . $response['status'] . ')' : '');
            foreach ($batch as $row) {
                $attempts = (int) $row['attempts'];
                if ($attempts >= NotificationDispatcher::MAX_ATTEMPTS) {
                    $fallback['delivery_failed'][] = $row;
                    continue;
                }
                $this->connection->executeStatement(
                    "UPDATE s25_guard25_notification SET status = 'pending', next_attempt_at = :next, last_error = :error WHERE id = :id",
                    ['id' => $row['id'], 'error' => $error, 'next' => $now->modify('+' . NotificationDispatcher::BACKOFF_MINUTES[$attempts - 1] . ' minutes')->format('Y-m-d H:i:s.v')]
                );
                ++$result['retry'];
            }
        }
        foreach ($fallback as $reason => $group) {
            $result['fallback'] += $this->fallBack($group, $reason);
        }

        return $result;
    }

    /**
     * @param list<array<string, mixed>> $rows
     *
     * @return array{outcome: string, status: int, body: array<string, mixed>}
     */
    private function send(array $rows): array
    {
        try {
            return $this->cloud->call(self::PATH, ['cooldownMinutes' => self::COOLDOWN_MINUTES, 'alerts' => array_map(self::alert(...), $rows)], 10, 20);
        } catch (\Throwable) {
            return ['outcome' => CloudClient::ERROR, 'status' => 0, 'body' => []];
        }
    }

    /**
     * @param array<string, mixed> $row
     *
     * @return array{id: int, event: string, severity: string, subject: string, lines: list<string>, occurredAt: string}
     */
    private static function alert(array $row): array
    {
        $event = substr((string) preg_replace('/[^a-z0-9_.]/', '_', strtolower((string) ($row['event'] ?? $row['type']))), 0, 100);
        $lines = [];
        foreach (\array_slice(explode("\n", str_replace("\r", '', (string) $row['body_text'])), 0, self::MAX_LINES) as $line) {
            $lines[] = mb_substr($line, 0, self::MAX_LINE_LENGTH);
        }
        $subject = trim(mb_substr((string) $row['subject'], 0, self::MAX_SUBJECT_LENGTH));
        $severity = (string) $row['severity'];

        return [
            'id' => (int) $row['id'],
            'event' => $event === '' ? 'alert' : $event,
            'severity' => isset(Alert::SEVERITIES[$severity]) ? $severity : 'medium',
            'subject' => $subject === '' ? '[guard25] Security alert' : $subject,
            'lines' => $lines,
            'occurredAt' => (new \DateTimeImmutable((string) $row['created_at'], new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z'),
        ];
    }

    /** @param list<array<string, mixed>> $rows */
    private function fallBack(array $rows, string $reason): int
    {
        try {
            $recipients = $this->recipients->resolve();
        } catch (\Throwable) {
            $recipients = [];
        }
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.v');
        $queued = 0;
        foreach ($rows as $row) {
            foreach ($recipients as $recipient) {
                $queued += (int) $this->connection->executeStatement(
                    "INSERT IGNORE INTO s25_guard25_notification
                     (dedup_key, audit_id, type, severity, recipient, channel, subject, body_text, body_html, status, attempts, next_attempt_at, created_at)
                     SELECT :dedup, audit_id, type, severity, :recipient, :channel, subject, body_text, body_html, 'pending', 0, :now, created_at
                     FROM s25_guard25_notification WHERE id = :id",
                    ['dedup' => hash('sha256', 'fallback' . "\0" . $row['id'] . "\0" . $recipient, true), 'recipient' => $recipient,
                        'channel' => NotificationService::CHANNEL_MAIL, 'now' => $now, 'id' => $row['id']],
                    ['dedup' => ParameterType::BINARY]
                );
            }
            $this->finish((int) $row['id'], 'fallback', self::REASONS[$reason] . ($recipients === [] ? ' No local recipient found.' : ''));
        }
        try {
            $this->audit->warning('Security alerts delivered locally', ['event' => self::EVENT, 'result' => $reason, 'count' => \count($rows)]);
        } catch (\Throwable) {
        }

        return \count($rows);
    }

    private function finish(int $id, string $status, ?string $error): void
    {
        $this->connection->executeStatement(
            'UPDATE s25_guard25_notification SET status = :status, last_error = :error WHERE id = :id',
            ['id' => $id, 'status' => $status, 'error' => $error]
        );
    }
}
