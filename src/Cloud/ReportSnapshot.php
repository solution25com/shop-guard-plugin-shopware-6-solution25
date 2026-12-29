<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Doctrine\DBAL\Connection;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Monitoring\SecurityState;

final class ReportSnapshot
{
    public const STATE_KEY = 'report_snapshot';

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly Entitlements $entitlements,
        private readonly SecurityState $state,
        private readonly Connection $connection,
    ) {
    }

    public function due(): bool
    {
        if (!$this->entitlements->allows(Feature::SECURITY_REPORTS)) {
            return false;
        }
        try {
            $state = $this->state->get(self::STATE_KEY);
        } catch (\Throwable) {
            return false;
        }

        return !\is_array($state) || ($state['day'] ?? null) !== gmdate('Y-m-d');
    }

    public function send(): bool
    {
        if (!$this->entitlements->allows(Feature::SECURITY_REPORTS)) {
            return false;
        }
        $day = gmdate('Y-m-d');
        $response = $this->cloud->call('/v1/reports/snapshot', ['day' => $day, 'metrics' => $this->metrics()], 15, 30);
        if ($response['outcome'] !== CloudClient::OK) {
            return false;
        }
        $this->state->set(self::STATE_KEY, ['day' => $day, 'sentAt' => time()]);

        return true;
    }

    /** @return array<string, int> */
    public function metrics(): array
    {
        $since = gmdate('Y-m-d H:i:s.000', time() - 86400);
        $severities = $this->pairs("SELECT `severity`, COUNT(*) FROM `s25_guard25_scan_issue` WHERE `status` = 'open' GROUP BY `severity`");
        $lastScan = $this->value("SELECT TIMESTAMPDIFF(HOUR, MAX(`finished_at`), UTC_TIMESTAMP(3)) FROM `s25_guard25_scan` WHERE `finished_at` IS NOT NULL AND `status` <> 'failed'");

        $metrics = [
            'open_findings_critical' => (int) ($severities['critical'] ?? 0),
            'open_findings_high' => (int) ($severities['high'] ?? 0),
            'open_findings_medium' => (int) ($severities['medium'] ?? 0),
            'failed_admin_logins' => $this->value("SELECT COUNT(*) FROM `s25_guard25_audit` WHERE `event` = 'admin_login.failure' AND `occurred_at` >= :since", $since),
            'failed_customer_logins' => $this->value('SELECT COUNT(*) FROM `s25_guard25_storefront_failure` WHERE `created_at` >= :since', $since),
            'blocked_ips' => $this->value('SELECT COUNT(*) FROM `s25_guard25_ip_ban` WHERE `last_lockout_at` >= :since', $since),
            'admins' => $this->value('SELECT COUNT(*) FROM `user` WHERE `admin` = 1 AND `active` = 1'),
            'admins_without_2fa' => $this->value('SELECT COUNT(*) FROM `user` LEFT JOIN `s25_guard25_2fa` `tfa` ON `tfa`.`user_id` = `user`.`id` AND `tfa`.`enabled` = 1 WHERE `user`.`admin` = 1 AND `user`.`active` = 1 AND `tfa`.`user_id` IS NULL'),
            'leaked_passwords' => $this->value('SELECT COUNT(*) FROM `s25_guard25_password_check` WHERE `breached_at` IS NOT NULL'),
            'weak_passwords' => $this->value("SELECT COUNT(*) FROM `s25_guard25_weak_password` WHERE `status` = 'weak'"),
            'scan_age_hours' => $lastScan,
        ];

        return array_map(static fn (?int $value): int => max(0, (int) $value), array_filter($metrics, static fn (?int $value): bool => $value !== null));
    }

    private function value(string $sql, ?string $since = null): ?int
    {
        try {
            $value = $this->connection->fetchOne($sql, $since === null ? [] : ['since' => $since]);
        } catch (\Throwable) {
            return null;
        }

        return $value === false || $value === null ? null : (int) $value;
    }

    /** @return array<string, int> */
    private function pairs(string $sql): array
    {
        try {
            return array_map('intval', $this->connection->fetchAllKeyValue($sql));
        } catch (\Throwable) {
            return [];
        }
    }
}
