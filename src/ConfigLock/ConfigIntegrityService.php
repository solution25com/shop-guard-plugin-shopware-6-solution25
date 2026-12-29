<?php declare(strict_types=1);

namespace Solu1Guard25\ConfigLock;

use Doctrine\DBAL\Connection;
use Shopware\Core\System\SystemConfig\Event\SystemConfigMultipleChangedEvent;
use Solu1Guard25\Monitoring\SecurityState;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Configuration integrity (P2.5): a keyed fingerprint (HMAC-SHA256, key derived from APP_SECRET, which is not stored in
 * the database) over every stored row of the plugin namespace. Every write through SystemConfigService (trusted CLI,
 * unlocked Administration, installation defaults) refreshes the reference; a mismatch therefore means the database was
 * changed outside the supported workflows. Detection only: values are never reverted automatically.
 * Not a protection against a fully compromised server (whoever has APP_SECRET and the database can forge it).
 */
final class ConfigIntegrityService implements EventSubscriberInterface
{
    private const STATE_KEY = 'config_integrity';

    public function __construct(
        private readonly Connection $connection,
        private readonly SecurityState $state,
        private readonly string $appSecret,
        private readonly ?\Psr\Log\LoggerInterface $securityLogger = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [SystemConfigMultipleChangedEvent::class => ['onChanged', 100]];
    }

    public function onChanged(SystemConfigMultipleChangedEvent $event): void
    {
        foreach (array_keys($event->getConfig()) as $key) {
            if (str_starts_with((string) $key, ConfigSchema::PREFIX)) {
                $this->refreshReference();

                return;
            }
        }
    }

    public function refreshReference(): void
    {
        try {
            $this->state->set(self::STATE_KEY, ['fingerprint' => $this->fingerprint(), 'updatedAt' => gmdate('Y-m-d H:i:s')]);
        } catch (\Throwable) {
            // Monitoring must never block the configuration write itself.
        }
    }

    /** @return array{status: string, explanation: string, updatedAt: ?string, overrides: list<string>} status: pass | failed | unknown */
    public function verify(): array
    {
        try {
            $overrides = array_map('strval', $this->connection->fetchFirstColumn(
                'SELECT DISTINCT configuration_key FROM system_config WHERE (LOWER(TRIM(configuration_key)) LIKE :p OR LOWER(TRIM(configuration_key)) IN (:a, :b)) AND (sales_channel_id IS NOT NULL OR BINARY configuration_key NOT LIKE BINARY :exact)',
                ['p' => strtolower(ConfigSchema::PREFIX) . '%', 'a' => 'solu1guard25', 'b' => 'solu1guard25.config', 'exact' => ConfigSchema::PREFIX . '%']
            ));
            $reference = $this->state->get(self::STATE_KEY);
            if (!is_array($reference) || !isset($reference['fingerprint'])) {
                // First run: establish the baseline (cannot tell what happened before).
                $this->refreshReference();

                return ['status' => 'unknown', 'explanation' => 'Integrity reference created now; changes before this point cannot be verified.', 'updatedAt' => null, 'overrides' => $overrides];
            }
            $current = $this->fingerprint();
            $matches = hash_equals((string) $reference['fingerprint'], $current);
            if (!$matches || $overrides !== []) {
                $this->alertOnce($current, $matches ? 'sales-channel specific values: ' . implode(', ', $overrides) : 'stored values differ from the last supported change');
            }
            if (!$matches) {
                return ['status' => 'failed', 'explanation' => 'Stored security settings differ from the last change made through Shopware or the plugin CLI: the database was modified directly.',
                    'updatedAt' => $reference['updatedAt'] ?? null, 'overrides' => $overrides];
            }
            if ($overrides !== []) {
                return ['status' => 'failed', 'explanation' => 'Sales-channel specific or non-canonical rows exist for security settings (not supported, possibly written directly): ' . implode(', ', $overrides),
                    'updatedAt' => $reference['updatedAt'] ?? null, 'overrides' => $overrides];
            }

            return ['status' => 'pass', 'explanation' => 'Stored security settings match the last supported change (' . ($reference['updatedAt'] ?? '?') . ' UTC).',
                'updatedAt' => $reference['updatedAt'] ?? null, 'overrides' => []];
        } catch (\Throwable) {
            return ['status' => 'unknown', 'explanation' => 'Integrity could not be verified.', 'updatedAt' => null, 'overrides' => []];
        }
    }

    private function alertOnce(string $fingerprint, string $reason): void
    {
        if ($this->securityLogger === null || ($this->state->get('config_integrity_alerted')['fingerprint'] ?? null) === $fingerprint) {
            return;
        }
        $this->state->set('config_integrity_alerted', ['fingerprint' => $fingerprint, 'at' => gmdate('Y-m-d H:i:s')]);
        $this->securityLogger->critical('Security configuration changed outside supported workflows', [
            'event' => 'configuration.integrity_failed', 'result' => mb_substr($reason, 0, 200), 'severity' => 'critical',
        ]);
    }

    private function fingerprint(): string
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT configuration_key, LOWER(HEX(sales_channel_id)) AS sc, configuration_value FROM system_config
             WHERE LOWER(TRIM(configuration_key)) LIKE :p OR LOWER(TRIM(configuration_key)) IN (:a, :b) ORDER BY BINARY configuration_key, sc',
            ['p' => strtolower(ConfigSchema::PREFIX) . '%', 'a' => 'solu1guard25', 'b' => 'solu1guard25.config']
        );
        $canonical = [];
        foreach ($rows as $row) {
            $decoded = json_decode((string) $row['configuration_value'], true);
            $canonical[] = [$row['configuration_key'], $row['sc'], $decoded['_value'] ?? null];
        }
        $key = hash_hmac('sha256', 'solution25-security-config-integrity-v1', $this->appSecret, true);

        return base64_encode(hash_hmac('sha256', json_encode($canonical, JSON_THROW_ON_ERROR), $key, true));
    }
}
