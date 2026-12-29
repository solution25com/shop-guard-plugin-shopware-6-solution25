<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Doctrine\DBAL\Connection;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * Feature 9: API integrations and personal access keys that need review —
 * unused for N days, never used, older than M days, administrator integrations,
 * keys of inactive users. Review only: nothing is revoked automatically.
 */
final class CredentialHygieneService
{
    private const PREFIX = 'Solu1Guard25.config.';

    public function __construct(
        private readonly Connection $connection,
        private readonly SystemConfigService $config,
    ) {
    }

    /** @return array{unusedDays: int, maxAgeDays: int, items: list<array<string, mixed>>} */
    public function review(): array
    {
        $unusedDays = max(1, min(3650, $this->config->getInt(self::PREFIX . 'credentialUnusedDays') ?: 90));
        $maxAgeDays = max(1, min(3650, $this->config->getInt(self::PREFIX . 'credentialMaxAgeDays') ?: 365));
        $unusedCutoff = gmdate('Y-m-d H:i:s', time() - $unusedDays * 86400);
        $ageCutoff = gmdate('Y-m-d H:i:s', time() - $maxAgeDays * 86400);
        $items = [];

        $integrations = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(i.id)) AS id, i.label, i.admin, i.created_at, i.last_usage_at,
                    (SELECT COUNT(*) FROM app a WHERE a.integration_id = i.id) AS app_count
             FROM integration i WHERE i.deleted_at IS NULL'
        );
        foreach ($integrations as $row) {
            if ((int) $row['app_count'] > 0) {
                continue; // managed by an app; app lifecycle monitoring covers it
            }
            $reasons = $this->reasons($row['last_usage_at'], (string) $row['created_at'], $unusedCutoff, $ageCutoff, $unusedDays, $maxAgeDays);
            if ((bool) $row['admin']) {
                $reasons[] = 'administrator rights';
            }
            if ($reasons !== []) {
                $items[] = ['type' => 'integration', 'id' => $row['id'], 'name' => (string) $row['label'], 'owner' => null,
                    'createdAt' => $row['created_at'], 'lastUsageAt' => $row['last_usage_at'], 'reasons' => $reasons];
            }
        }

        $keys = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(k.id)) AS id, k.created_at, k.last_usage_at, u.username, u.active, u.admin
             FROM user_access_key k INNER JOIN user u ON u.id = k.user_id'
        );
        foreach ($keys as $row) {
            $reasons = $this->reasons($row['last_usage_at'], (string) $row['created_at'], $unusedCutoff, $ageCutoff, $unusedDays, $maxAgeDays);
            if (!(bool) $row['active']) {
                $reasons[] = 'owner account inactive';
            }
            if ($reasons !== []) {
                $items[] = ['type' => 'personal key', 'id' => $row['id'], 'name' => 'Key of ' . $row['username'] . ((bool) $row['admin'] ? ' (administrator)' : ''),
                    'owner' => (string) $row['username'], 'createdAt' => $row['created_at'], 'lastUsageAt' => $row['last_usage_at'], 'reasons' => $reasons];
            }
        }

        return ['unusedDays' => $unusedDays, 'maxAgeDays' => $maxAgeDays, 'items' => $items];
    }

    /** @return list<string> */
    private function reasons(?string $lastUsage, string $createdAt, string $unusedCutoff, string $ageCutoff, int $unusedDays, int $maxAgeDays): array
    {
        $reasons = [];
        if ($lastUsage === null && $createdAt < $unusedCutoff) {
            $reasons[] = 'never used';
        } elseif ($lastUsage !== null && $lastUsage < $unusedCutoff) {
            $reasons[] = 'unused for more than ' . $unusedDays . ' days';
        }
        if ($createdAt < $ageCutoff) {
            $reasons[] = 'older than ' . $maxAgeDays . ' days';
        }

        return $reasons;
    }
}
