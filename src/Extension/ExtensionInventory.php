<?php declare(strict_types=1);

namespace Solu1Guard25\Extension;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Defaults;
use Solu1Guard25\Monitoring\SecurityState;

/**
 * Inventory of installed plugins and apps plus their lifecycle history.
 *
 * observation = observed  : reported by a Shopware lifecycle event
 *             = inferred  : detected by reconciliation (state changed without an observable event)
 *             = baseline  : initial snapshot when monitoring started (no history is invented)
 */
final class ExtensionInventory
{
    public function __construct(
        private readonly Connection $connection,
        private readonly LoggerInterface $securityLogger,
        private readonly SecurityState $state,
    ) {
    }

    /** @param array{actor: string, actor_id: ?string, source: string} $actor */
    public function record(string $type, string $name, ?string $label, ?string $version, bool $active, bool $installed, string $action, ?string $previousVersion, string $observation, array $actor): void
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.v');
        $this->connection->executeStatement(
            'INSERT INTO s25_guard25_extension (name, type, label, version, active, installed, installed_at, first_seen_at, last_change_at)
             VALUES (:name, :type, :label, :version, :active, :installed, :installedAt, :now, :now)
             ON DUPLICATE KEY UPDATE label = COALESCE(VALUES(label), label), version = VALUES(version), active = VALUES(active),
                installed = VALUES(installed), installed_at = COALESCE(installed_at, VALUES(installed_at)), last_change_at = VALUES(last_change_at)',
            ['name' => $name, 'type' => $type, 'label' => $label, 'version' => $version, 'active' => (int) $active, 'installed' => (int) $installed,
                'installedAt' => $action === 'installed' ? $now : null, 'now' => $now]
        );
        $this->connection->insert('s25_guard25_extension_event', [
            'extension_name' => $name, 'extension_type' => $type, 'action' => $action, 'version' => $version,
            'previous_version' => $previousVersion, 'actor' => mb_substr($actor['actor'], 0, 255), 'source' => $actor['source'],
            'observation' => $observation, 'occurred_at' => $now,
        ]);
        if ($observation !== 'baseline') {
            $this->securityLogger->info('Extension lifecycle change', array_filter([
                'event' => 'extension.' . $action,
                'extension' => $label ? $label . ' (' . $name . ')' : $name,
                'extension_type' => $type,
                'version' => $version,
                'previous_version' => $previousVersion,
                'observation' => $observation,
                'actor' => $actor['actor'],
                'actor_id' => $actor['actor_id'],
                'source' => $actor['source'],
            ], static fn ($v) => $v !== null && $v !== ''));
        }
    }

    /**
     * Compares the live plugin/app tables with the inventory and records the
     * differences as inferred events. The first run records a baseline only.
     *
     * @return int number of recorded changes
     */
    public function reconcile(): int
    {
        // One reconciliation at a time across workers/requests (no duplicate inferred events).
        if ((int) $this->connection->fetchOne("SELECT GET_LOCK('s25_guard25_reconcile', 0)") !== 1) {
            return 0;
        }
        try {
            return $this->doReconcile();
        } finally {
            $this->connection->fetchOne("SELECT RELEASE_LOCK('s25_guard25_reconcile')");
        }
    }

    private function doReconcile(): int
    {
        $live = $this->liveExtensions();
        $known = [];
        foreach ($this->connection->fetchAllAssociative('SELECT * FROM s25_guard25_extension') as $row) {
            $known[$row['type'] . ':' . $row['name']] = $row;
        }
        $baseline = $this->state->get('extension_baseline_at') === null;
        $system = ['actor' => $baseline ? 'Initial inventory snapshot' : 'Unknown (detected by reconciliation)', 'actor_id' => null, 'source' => 'System'];
        $changes = 0;

        foreach ($live as $key => $ext) {
            $row = $known[$key] ?? null;
            if ($baseline) {
                $this->record($ext['type'], $ext['name'], $ext['label'], $ext['version'], $ext['active'], true, 'snapshot', null, 'baseline', $system);
                continue;
            }
            if ($row === null || !(bool) $row['installed']) {
                $this->record($ext['type'], $ext['name'], $ext['label'], $ext['version'], $ext['active'], true, 'installed', null, 'inferred', $system);
                ++$changes;
                continue;
            }
            if ((string) $row['version'] !== (string) $ext['version']) {
                $this->record($ext['type'], $ext['name'], $ext['label'], $ext['version'], $ext['active'], true, 'updated', $row['version'], 'inferred', $system);
                ++$changes;
            }
            if ((bool) $row['active'] !== $ext['active']) {
                $this->record($ext['type'], $ext['name'], $ext['label'], $ext['version'], $ext['active'], true, $ext['active'] ? 'activated' : 'deactivated', null, 'inferred', $system);
                ++$changes;
            }
        }
        foreach ($known as $key => $row) {
            if ((bool) $row['installed'] && !isset($live[$key])) {
                $this->record($row['type'], $row['name'], $row['label'], $row['version'], false, false, 'uninstalled', null, 'inferred', $system);
                ++$changes;
            }
        }
        if ($baseline) {
            $this->state->setIfMissing('extension_baseline_at', gmdate('Y-m-d H:i:s'));
        }

        return $changes;
    }

    /** @return array<string, array{type: string, name: string, label: ?string, version: string, active: bool}> */
    private function liveExtensions(): array
    {
        $language = hex2bin(Defaults::LANGUAGE_SYSTEM);
        $result = [];
        $plugins = $this->connection->fetchAllAssociative(
            'SELECT p.name, p.version, p.active, t.label FROM plugin p
             LEFT JOIN plugin_translation t ON t.plugin_id = p.id AND t.language_id = :lang
             WHERE p.installed_at IS NOT NULL',
            ['lang' => $language]
        );
        foreach ($plugins as $p) {
            $result['plugin:' . $p['name']] = ['type' => 'plugin', 'name' => $p['name'], 'label' => $p['label'], 'version' => (string) $p['version'], 'active' => (bool) $p['active']];
        }
        $apps = $this->connection->fetchAllAssociative(
            'SELECT a.name, a.version, a.active, t.label FROM app a
             LEFT JOIN app_translation t ON t.app_id = a.id AND t.language_id = :lang',
            ['lang' => $language]
        );
        foreach ($apps as $a) {
            $result['app:' . $a['name']] = ['type' => 'app', 'name' => $a['name'], 'label' => $a['label'], 'version' => (string) $a['version'], 'active' => (bool) $a['active']];
        }

        return $result;
    }
}
