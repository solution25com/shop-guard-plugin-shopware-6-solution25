<?php declare(strict_types=1);

namespace Solu1Guard25\Retention;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTaskHandler;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * Idempotent, batched cleanup of this plugin's tables only. Active lockouts
 * are always preserved until they expire.
 */
final class CleanupSecurityDataTaskHandler extends ScheduledTaskHandler
{
    private const BATCH = 500;

    public function __construct(
        EntityRepository $scheduledTaskRepository,
        LoggerInterface $exceptionLogger,
        private readonly Connection $connection,
        private readonly SystemConfigService $config,
        private readonly LoggerInterface $securityLogger,
    ) {
        parent::__construct($scheduledTaskRepository, $exceptionLogger);
    }

    public function run(): void
    {
        $this->cleanup(new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
    }

    /** @return array<string, int> deleted rows per category */
    public function cleanup(\DateTimeImmutable $now): array
    {
        $time = $now->format('Y-m-d H:i:s.v');
        $ipDays = max(1, min(365, $this->config->getInt('Solu1Guard25.config.ipRetentionDays') ?: 30));
        $auditDays = max(1, min(3650, $this->config->getInt('Solu1Guard25.config.auditRetentionDays') ?: 90));
        $ipCutoff = $now->modify('-' . $ipDays . ' days')->format('Y-m-d H:i:s.v');

        $result = [
            'audit' => $this->batched('DELETE FROM s25_guard25_audit WHERE occurred_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => $now->modify('-' . $auditDays . ' days')->format('Y-m-d H:i:s.v')]),
            'expired_locks' => $this->batched('DELETE FROM s25_guard25_login_attempt WHERE last_attempt_at < :cutoff AND locked_until IS NOT NULL AND locked_until <= :now LIMIT ' . self::BATCH,
                ['cutoff' => $ipCutoff, 'now' => $time]),
            'inactive_ips' => $this->batched('DELETE FROM s25_guard25_login_attempt WHERE last_attempt_at < :cutoff AND locked_until IS NULL LIMIT ' . self::BATCH,
                ['cutoff' => $ipCutoff]),
            'verified_tokens' => $this->batched('DELETE FROM s25_guard25_verified_token WHERE expires_at <= :now LIMIT ' . self::BATCH, ['now' => $time]),
            'verified_sessions' => $this->batched('DELETE FROM s25_guard25_verified_session WHERE expires_at <= :now LIMIT ' . self::BATCH, ['now' => $time]),
            'session_tokens' => $this->batched('DELETE FROM s25_guard25_session_token WHERE expires_at <= :now LIMIT ' . self::BATCH, ['now' => $time]),
            'admin_sessions' => $this->batched('DELETE FROM s25_guard25_admin_session WHERE expires_at <= :now
                AND NOT EXISTS (SELECT 1 FROM s25_guard25_session_token t WHERE t.session_id = s25_guard25_admin_session.id) LIMIT ' . self::BATCH, ['now' => $time]),
            'notifications' => $this->batched("DELETE FROM s25_guard25_notification WHERE created_at < :cutoff AND status IN ('sent', 'failed', 'suppressed', 'fallback') LIMIT " . self::BATCH,
                ['cutoff' => $now->modify('-' . $auditDays . ' days')->format('Y-m-d H:i:s.v')]),
            'extension_events' => $this->batched("DELETE FROM s25_guard25_extension_event WHERE occurred_at < :cutoff AND observation <> 'baseline' LIMIT " . self::BATCH,
                ['cutoff' => $now->modify('-' . $auditDays . ' days')->format('Y-m-d H:i:s.v')]),
            'known_ips' => $this->batched('DELETE FROM s25_guard25_known_ip WHERE last_seen_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => $now->modify('-' . $auditDays . ' days')->format('Y-m-d H:i:s.v')]),
            'pending_enrollments' => $this->batched('UPDATE s25_guard25_2fa SET pending_secret = NULL, pending_expires_at = NULL WHERE pending_expires_at <= :now LIMIT ' . self::BATCH, ['now' => $time]),
            'storefront_failures' => $this->batched('DELETE FROM s25_guard25_storefront_failure WHERE created_at < :cutoff LIMIT ' . self::BATCH, ['cutoff' => $ipCutoff]),
            'resolved_findings' => $this->batched("DELETE FROM s25_guard25_scan_issue WHERE status = 'resolved' AND resolved_at < :cutoff LIMIT " . self::BATCH,
                ['cutoff' => $now->modify('-' . $auditDays . ' days')->format('Y-m-d H:i:s.v')]),
            'old_scans' => $this->batched("DELETE FROM s25_guard25_scan WHERE started_at < :cutoff AND status <> 'running' LIMIT " . self::BATCH,
                ['cutoff' => $now->modify('-' . $auditDays . ' days')->format('Y-m-d H:i:s.v')]),
            'expired_bans' => $this->batched('DELETE FROM s25_guard25_ip_ban WHERE expires_at IS NOT NULL AND expires_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => $now->modify('-' . max(1, min(365, $this->config->getInt('Solu1Guard25.config.banEscalationDays') ?: 30)) . ' days')->format('Y-m-d H:i:s.v')]),
        ];

        if ($result['expired_locks'] > 0) {
            $this->securityLogger->info('Expired IP locks removed', ['event' => 'admin_login.ip_lock_expired_removed', 'result' => (string) $result['expired_locks']]);
        }

        return $result;
    }

    private function batched(string $sql, array $params): int
    {
        $total = 0;
        do {
            $affected = (int) $this->connection->executeStatement($sql, $params);
            $total += $affected;
        } while ($affected === self::BATCH);

        return $total;
    }
}
