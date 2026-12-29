<?php declare(strict_types=1);

namespace Solu1Guard25\ConfigLock;

use Doctrine\DBAL\Connection;
use Shopware\Core\System\SystemConfig\SymfonySystemConfigService;
use Shopware\Core\System\SystemConfig\Util\ConfigReader;

/**
 * The plugin's configuration fields: config.xml (core ConfigReader: names, types, defaults, labels, options) merged
 * with config-meta.php (documentation and policy). Used by the Security Center, the CLI and audit severity.
 * Enforcement does not depend on this list (namespace based), so a field missing here is still locked.
 */
final class ConfigSchema
{
    public const PREFIX = 'Solu1Guard25.config.';
    public const CATEGORIES = ['authentication', 'login', 'api', 'scan', 'monitoring', 'notifications', 'audit'];

    /**
     * Every spelling that MySQL (case-insensitive collation), core's trim() after the before-event, or the nested
     * config loader would resolve to this plugin's namespace: padded keys, other letter case and parent keys
     * ("Solu1Guard25.config" with a nested array). Review finding P0-1.
     */
    public static function isProtectedKey(string $key): bool
    {
        $normalized = strtolower(trim($key));

        return str_starts_with($normalized, strtolower(self::PREFIX))
            || in_array(rtrim($normalized, '.'), ['solu1guard25', 'solu1guard25.config'], true);
    }

    /** True only for the exact, canonical key of a known field. */
    public function isCanonicalKey(string $key): bool
    {
        return str_starts_with($key, self::PREFIX) && isset($this->fields()[substr($key, strlen(self::PREFIX))]);
    }

    /**
     * Stored keys that MySQL resolves the given keys to, using the column's own collation (utf8mb4_unicode_ci treats
     * case, accents and ß/ss as equal; core deletes and REPLACEs with this comparison). Review re-check P0.
     *
     * @param list<string> $keys
     * @return list<string>
     */
    public function storedKeysMatching(array $keys): array
    {
        if ($keys === []) {
            return [];
        }

        return array_map('strval', $this->connection->fetchFirstColumn(
            'SELECT DISTINCT configuration_key FROM system_config WHERE configuration_key IN (:keys)',
            ['keys' => array_values(array_unique(array_map('trim', $keys)))],
            ['keys' => \Doctrine\DBAL\ArrayParameterType::STRING]
        ));
    }

    /** @var array<string, array<string, mixed>>|null */
    private ?array $fields = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly ?SymfonySystemConfigService $staticConfig = null,
        private readonly string $configXml = __DIR__ . '/../Resources/config/config.xml',
        private readonly string $metaFile = __DIR__ . '/../Resources/config/config-meta.php',
    ) {
    }

    /** @return array<string, array<string, mixed>> name => field */
    public function fields(): array
    {
        if ($this->fields !== null) {
            return $this->fields;
        }
        $meta = require $this->metaFile;
        $fields = [];
        foreach (self::cards((new ConfigReader())->read($this->configXml)) as $card) {
            foreach ($card['elements'] ?? [] as $element) {
                $name = (string) $element['name'];
                $m = $meta[$name] ?? [];
                $options = [];
                foreach ($element['options'] ?? [] as $option) {
                    $options[] = ['id' => $option['id'], 'name' => $option['name']['en-GB'] ?? $option['id']];
                }
                $fields[$name] = [
                    'name' => $name, 'key' => self::PREFIX . $name, 'type' => (string) $element['type'],
                    'label' => $element['label']['en-GB'] ?? $name, 'labelDe' => $element['label']['de-DE'] ?? null,
                    'card' => $card['title']['en-GB'] ?? '', 'default' => $element['defaultValue'] ?? null, 'options' => $options,
                    'category' => $m['category'] ?? 'other', 'description' => $m['description'] ?? null, 'impact' => $m['impact'] ?? null,
                    'recommended' => $m['recommended'] ?? null, 'secure' => $m['secure'] ?? null, 'secureOrder' => $m['secureOrder'] ?? null,
                    'depends' => $m['depends'] ?? [], 'features' => array_values((array) ($m['feature'] ?? [])),
                    'sensitive' => (bool) ($m['sensitive'] ?? false), 'documented' => isset($meta[$name]),
                    'range' => self::range($name),
                ];
            }
        }

        return $this->fields = $fields;
    }

    /** @return array<string, mixed>|null */
    public function field(string $name): ?array
    {
        $name = str_starts_with($name, self::PREFIX) ? substr($name, strlen(self::PREFIX)) : $name;

        return $this->fields()[$name] ?? null;
    }

    public function has(string $name): bool
    {
        return $this->field($name) !== null;
    }

    /** @return array<string, mixed> name => stored value (global scope, only keys that are stored) */
    public function storedValues(): array
    {
        $rows = $this->connection->fetchAllKeyValue(
            'SELECT configuration_key, configuration_value FROM system_config WHERE configuration_key LIKE :p AND sales_channel_id IS NULL',
            ['p' => self::PREFIX . '%']
        );
        $values = [];
        foreach ($rows as $key => $json) {
            $decoded = json_decode((string) $json, true);
            $values[substr((string) $key, strlen(self::PREFIX))] = is_array($decoded) && array_key_exists('_value', $decoded) ? $decoded['_value'] : null;
        }

        return $values;
    }

    /** @return list<string> keys of this namespace that have sales-channel specific rows (not supported, flagged) */
    public function salesChannelOverrides(): array
    {
        return array_map('strval', $this->connection->fetchFirstColumn(
            'SELECT DISTINCT configuration_key FROM system_config WHERE configuration_key LIKE :p AND sales_channel_id IS NOT NULL', ['p' => self::PREFIX . '%']
        ));
    }

    public function staticValue(string $name): mixed
    {
        return $this->staticConfig?->get(self::PREFIX . $name);
    }

    public function isStatic(string $name): bool
    {
        return $this->staticConfig?->has(self::PREFIX . $name) ?? false;
    }

    /** @return array{value: mixed, source: string} source: static | database | default */
    public function effective(string $name, ?array $stored = null): array
    {
        if ($this->isStatic($name)) {
            return ['value' => $this->staticValue($name), 'source' => 'static'];
        }
        $stored ??= $this->storedValues();
        if (array_key_exists($name, $stored)) {
            return ['value' => $stored[$name], 'source' => 'database'];
        }

        return ['value' => $this->fields()[$name]['default'] ?? null, 'source' => 'default'];
    }

    /** True when the change makes the protection weaker (used for confirmations, audit severity and forced alerts). */
    public function isWeakening(string $name, mixed $old, mixed $new): bool
    {
        $field = $this->field($name);
        if ($field === null || $old === $new) {
            return false;
        }
        $old ??= $field['default'];
        if (is_array($field['secureOrder'])) {
            $rank = array_flip($field['secureOrder']);

            return ($rank[(string) $new] ?? 0) < ($rank[(string) $old] ?? 0);
        }

        return match ($field['secure']) {
            true => (bool) $old && !$new,
            false => !$old && (bool) $new,
            'higher' => (int) $new < (int) $old,
            'lower' => (int) $new > (int) $old,
            default => in_array($name, ['trustedNetworks', 'adminAllowlist', 'notificationRecipients', 'scriptAllowedDomains'], true),
        };
    }

    /** Converts CLI/import text to the field's type; null when it cannot be converted. */
    public function cast(string $name, mixed $value): mixed
    {
        $field = $this->field($name);
        if ($field === null || !is_string($value)) {
            return $value;
        }

        return match ($field['type']) {
            'bool' => match (strtolower(trim($value))) { 'true', '1', 'yes', 'on' => true, 'false', '0', 'no', 'off' => false, default => null },
            'int' => preg_match('/^-?\d+$/D', trim($value)) ? (int) trim($value) : null,
            default => str_replace('\n', "\n", $value),
        };
    }

    /**
     * ConfigReader::read() returns a flat card list up to 6.7.13 and tab definitions ({title, name, cards}) from 6.7.16.
     *
     * @param array<array<string, mixed>> $definitions
     *
     * @return list<array<string, mixed>>
     */
    private static function cards(array $definitions): array
    {
        $cards = [];
        foreach ($definitions as $definition) {
            if (\is_array($definition['cards'] ?? null)) {
                array_push($cards, ...array_values($definition['cards']));
            } else {
                $cards[] = $definition;
            }
        }

        return $cards;
    }

    /** @return array{0: int, 1: int}|null */
    private static function range(string $name): ?array
    {
        return [
            'loginThreshold' => [1, 100], 'lockMinutes' => [1, 1440], 'ipRetentionDays' => [1, 365], 'auditRetentionDays' => [1, 3650], 'enrollmentGraceDays' => [0, 365], 'twoFactorSessionHours' => [1, 168],
            'notificationCooldownMinutes' => [1, 1440], 'authFailedTotpThreshold' => [2, 100], 'credentialUnusedDays' => [1, 3650],
            'credentialMaxAgeDays' => [1, 3650], 'customerPasswordCheckLimit' => [0, 100000], 'adminPasswordRecheckDays' => [0, 365],
            'storefrontLoginThreshold' => [1, 100], 'storefrontLoginWindowMinutes' => [1, 1440], 'banFirstHours' => [1, 720], 'banRepeatHours' => [1, 8760],
            'banPermanentAfter' => [0, 100], 'banEscalationDays' => [1, 365],
        ][$name] ?? null;
    }
}
