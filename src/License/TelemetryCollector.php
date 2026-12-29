<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Doctrine\DBAL\Connection;
use Shopware\Core\Defaults;

final class TelemetryCollector
{
    public function __construct(private readonly Connection $connection)
    {
    }

    /**
     * @param list<string> $protections
     *
     * @return array<string, mixed>
     */
    public function collect(array $protections): array
    {
        $since = gmdate('Y-m-d H:i:s.000', time() - 7 * 86400);
        $telemetry = [
            'versions' => ['php' => \PHP_MAJOR_VERSION . '.' . \PHP_MINOR_VERSION . '.' . \PHP_RELEASE_VERSION],
            'protections' => array_values(array_filter($protections, static fn (string $feature): bool => preg_match('/^[a-z][a-z0-9_]{0,63}$/', $feature) === 1)),
            'counts' => array_filter([
                'open_findings' => $this->count("SELECT COUNT(*) FROM `s25_guard25_scan_issue` WHERE `status` = 'open'"),
                'failed_logins_7d' => $this->count("SELECT (SELECT COUNT(*) FROM `s25_guard25_audit` WHERE `event` = 'admin_login.failure' AND `occurred_at` >= :since) + (SELECT COUNT(*) FROM `s25_guard25_storefront_failure` WHERE `created_at` >= :since)", $since),
                'blocked_ips_7d' => $this->count('SELECT COUNT(*) FROM `s25_guard25_ip_ban` WHERE `last_lockout_at` >= :since', $since),
            ], static fn (?int $value): bool => $value !== null),
        ];
        $language = $this->language();
        if ($language !== null) {
            $telemetry['language'] = $language;
        }

        return $telemetry;
    }

    private function count(string $sql, ?string $since = null): ?int
    {
        try {
            $value = $this->connection->fetchOne($sql, $since === null ? [] : ['since' => $since]);
        } catch (\Throwable) {
            return null;
        }

        return max(0, (int) $value);
    }

    private function language(): ?string
    {
        try {
            $code = $this->connection->fetchOne('SELECT `locale`.`code` FROM `language` INNER JOIN `locale` ON `locale`.`id` = `language`.`locale_id` WHERE `language`.`id` = UNHEX(:id)', ['id' => Defaults::LANGUAGE_SYSTEM]);
        } catch (\Throwable) {
            return null;
        }

        return \is_string($code) && preg_match('/^[a-z]{2}(-[A-Z]{2})?$/', $code) === 1 ? $code : null;
    }
}
