<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner\Stage;

use Doctrine\DBAL\Connection;
use Shopware\Core\DevOps\Environment\EnvironmentHelper;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Scanner\CloudScanClient;
use Solu1Guard25\Scanner\HardeningFacts;
use Solu1Guard25\Scanner\ScanFindingTexts;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\StageResult;
use Symfony\Component\HttpFoundation\IpUtils;

final class ServerStateStage implements ScanStageInterface
{
    public const UNCHECKED = 'Server setup not checked (unknown): ';

    public function __construct(
        private readonly Connection $connection,
        private readonly CloudScanClient $client,
        private readonly string $projectDir,
        private readonly ?HardeningFacts $hardening = null,
    ) {
    }

    public static function getName(): string
    {
        return 'server';
    }

    public function runsIn(string $mode): bool
    {
        return $mode === ScanService::MODE_FULL;
    }

    public function run(ScanRun $run): StageResult
    {
        $seenIps = [];
        $facts = $this->facts($seenIps);
        $response = $this->client->site($facts);
        if ($response['outcome'] !== CloudClient::OK) {
            return CloudScanClient::unavailable($response['outcome'], self::UNCHECKED);
        }

        foreach ($response['findings'] as $finding) {
            if (!str_starts_with($finding['id'], 'server.') && !str_starts_with($finding['id'], 'headers.')) {
                continue;
            }
            $hardening = \is_array($facts['hardening'] ?? null) ? $facts['hardening'] : [];
            [$key, $label, $details] = match ($finding['id']) {
                'server.php_end_of_life', 'server.php_end_of_life_soon' => ['php', 'PHP ' . \PHP_VERSION, isset($finding['params']['until']) ? ['until' => $finding['params']['until']] : []],
                'server.env_world_readable' => ['env_permissions', '.env', []],
                'server.proxy_not_trusted' => ['trusted_proxies', 'TRUSTED_PROXIES', ['seenIps' => \array_slice($seenIps, 0, 5)]],
                'server.disk_space_low' => ['disk', $this->projectDir, []],
                'server.scheduled_tasks_not_running' => ['scheduled_tasks', $finding['params']['tasks'] ?? $finding['item'] ?? 'scheduled tasks', []],
                'server.queue_backlog' => ['queue', isset($finding['params']['since']) ? 'oldest waiting since ' . $finding['params']['since'] : ($finding['item'] ?? 'queue'), []],
                'server.app_env_not_prod' => ['app_env', 'APP_ENV=' . ($hardening['appEnv'] ?? '?'), []],
                'server.debug_enabled' => ['debug', 'APP_DEBUG', []],
                'server.https_missing' => ['https', 'APP_URL', []],
                'server.trusted_hosts_missing' => ['trusted_hosts', 'TRUSTED_HOSTS', []],
                'server.app_secret_weak' => ['app_secret', 'APP_SECRET', []],
                'server.rate_limiter_disabled' => ['rate_limiter', 'shopware.api.rate_limiter: ' . ($finding['params']['limiters'] ?? implode(', ', \is_array($hardening['rateLimiterDisabled'] ?? null) ? $hardening['rateLimiterDisabled'] : [])), []],
                'server.admin_worker_enabled' => ['admin_worker', 'shopware.admin_worker.enable_admin_worker', []],
                'server.html_sanitizer_disabled' => ['html_sanitizer', 'shopware.html_sanitizer.enabled', []],
                'headers.hsts_missing' => ['header:hsts', 'Strict-Transport-Security', self::headerDetails($hardening, 'strict-transport-security')],
                'headers.frame_protection_missing' => ['header:frame', 'X-Frame-Options / Content-Security-Policy frame-ancestors', self::headerDetails($hardening, 'x-frame-options')],
                'headers.nosniff_missing' => ['header:nosniff', 'X-Content-Type-Options', self::headerDetails($hardening, 'x-content-type-options')],
                'headers.referrer_policy_missing' => ['header:referrer', 'Referrer-Policy', []],
                'headers.csp_missing' => ['header:csp', 'Content-Security-Policy', []],
                default => [mb_substr($finding['key'], 0, 64), $finding['item'] ?? $finding['key'], $finding['params']],
            };
            $run->report(ScanFindingTexts::type($finding['id']), $finding['severity'], ScanFindingTexts::siteTitle($finding), 'server', $key, $label, $details);
        }

        return StageResult::done();
    }

    /**
     * @param list<string> $seenIps
     *
     * @return array<string, mixed>
     */
    private function facts(array &$seenIps): array
    {
        $facts = ['php' => \PHP_VERSION];

        $envFile = $this->projectDir . '/.env';
        if (is_file($envFile)) {
            $facts['env'] = ['worldReadable' => (fileperms($envFile) & 0o004) !== 0];
        }

        $ips = $this->recentClientIps();
        $private = array_values(array_filter($ips, static fn (string $ip): bool => IpUtils::isPrivateIp(str_ends_with($ip, '/64') ? substr($ip, 0, -3) : $ip)));
        $facts['proxy'] = [
            'trustedProxiesSet' => (string) EnvironmentHelper::getVariable('TRUSTED_PROXIES', '') !== '',
            'recentClientIps' => \count($ips),
            'recentPrivateIps' => \count($private),
        ];
        $seenIps = $ips;

        $free = @disk_free_space($this->projectDir);
        $total = @disk_total_space($this->projectDir);
        if ($free !== false && $total !== false && $total > 0) {
            $facts['disk'] = ['free' => (int) $free, 'total' => (int) $total];
        }

        if ($this->hardening !== null) {
            try {
                $facts['hardening'] = $this->hardening->collect();
            } catch (\Throwable) {
            }
        }

        $facts['overdueTasks'] = $this->overdueTasks();
        $waiting = $this->queueWaitingSince();
        if ($waiting !== null) {
            $facts['queueWaitingSince'] = $waiting;
        }

        return $facts;
    }

    /**
     * @param array<string, mixed> $hardening
     *
     * @return array<string, string>
     */
    private static function headerDetails(array $hardening, string $name): array
    {
        $value = \is_array($hardening['headers'] ?? null) ? ($hardening['headers'][$name] ?? null) : null;

        return \is_string($value) ? ['current' => mb_substr($value, 0, 200)] : [];
    }

    /** @return list<string> */
    private function recentClientIps(): array
    {
        $since = (new \DateTimeImmutable('-30 days', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s');
        $ips = $this->connection->fetchFirstColumn(
            "SELECT DISTINCT `ip` FROM `s25_guard25_storefront_failure` WHERE `created_at` > :since
             UNION SELECT DISTINCT CONVERT(JSON_UNQUOTE(JSON_EXTRACT(`context`, '$.client_ip')) USING utf8mb4) COLLATE utf8mb4_unicode_ci FROM `s25_guard25_audit`
             WHERE `occurred_at` > :since AND JSON_EXTRACT(`context`, '$.client_ip') IS NOT NULL LIMIT 200",
            ['since' => $since]
        );

        return array_values(array_unique(array_filter(array_map('strval', $ips), static fn (string $ip): bool => $ip !== '')));
    }

    /** @return list<string> */
    private function overdueTasks(): array
    {
        $overdue = $this->connection->fetchFirstColumn(
            'SELECT `name` FROM `scheduled_task` WHERE `name` LIKE :prefix AND `status` IN (:scheduled, :queued) AND `next_execution_time` < :limit',
            ['prefix' => 'solution25_guard25.%', 'scheduled' => 'scheduled', 'queued' => 'queued',
             'limit' => (new \DateTimeImmutable('-1 day', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s')]
        );

        return \array_slice(array_values(array_filter(array_map('strval', $overdue), static fn (string $name): bool => preg_match('/^[a-z0-9_.]{1,100}$/', $name) === 1)), 0, 50);
    }

    private function queueWaitingSince(): ?string
    {
        try {
            $oldest = $this->connection->fetchOne(
                'SELECT MIN(`available_at`) FROM `messenger_messages` WHERE `delivered_at` IS NULL AND `available_at` < :limit',
                ['limit' => (new \DateTimeImmutable('-1 hour', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s')]
            );
        } catch (\Throwable) {
            return null;
        }
        if (!\is_string($oldest)) {
            return null;
        }
        try {
            return (new \DateTimeImmutable($oldest, new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z');
        } catch (\Throwable) {
            return null;
        }
    }
}
