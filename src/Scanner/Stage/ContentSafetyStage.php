<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner\Stage;

use Doctrine\DBAL\Connection;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Scanner\CloudScanClient;
use Solu1Guard25\Scanner\ContentTags;
use Solu1Guard25\Scanner\ScanFindingTexts;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\StageResult;

final class ContentSafetyStage implements ScanStageInterface
{
    private const CONTENT_PATTERNS = ['%<script%', '%javascript:%', '%onerror=%', '%onload=%', '%eval(%', '%atob(%', '%document.cookie%', '%<iframe%', '%http-equiv%'];
    private const CUSTOMER_PATTERNS = ['%<script%', '%javascript:%', '%onerror%', '%onload%', '%<img%', '%<svg%', '%<iframe%', '%{{%', '%{\%%', '%${%'];
    private const LIMIT = 100;
    private const ROW_LIMIT = 500;
    private const MAX_ENTRIES_PER_REQUEST = 600;
    private const MAX_TAG_BYTES_PER_REQUEST = 4 * 1024 * 1024;
    private const MAX_DOMAINS = 50;
    private const UNCHECKED = 'Content areas not checked (unknown): ';

    private const AREAS = [
        'product' => [
            'sql' => 'SELECT LOWER(HEX(`product_id`)) AS `id`, `name` AS `label`, `description` AS `c0`, `slot_config` AS `c1` FROM `product_translation` WHERE %s',
            'columns' => ['description', 'slot_config'],
            'patterns' => self::CONTENT_PATTERNS,
        ],
        'category' => [
            'sql' => 'SELECT LOWER(HEX(`category_id`)) AS `id`, `name` AS `label`, `description` AS `c0`, `slot_config` AS `c1` FROM `category_translation` WHERE %s',
            'columns' => ['description', 'slot_config'],
            'patterns' => self::CONTENT_PATTERNS,
        ],
        'cms_page' => [
            'sql' => 'SELECT LOWER(HEX(`page`.`id`)) AS `id`, `page_translation`.`name` AS `label`, `slot_translation`.`config` AS `c0`
                FROM `cms_slot_translation` `slot_translation`
                INNER JOIN `cms_slot` `slot` ON `slot`.`id` = `slot_translation`.`cms_slot_id` AND `slot`.`version_id` = `slot_translation`.`cms_slot_version_id`
                INNER JOIN `cms_block` `block` ON `block`.`id` = `slot`.`cms_block_id` AND `block`.`version_id` = `slot`.`cms_block_version_id`
                INNER JOIN `cms_section` `section` ON `section`.`id` = `block`.`cms_section_id` AND `section`.`version_id` = `block`.`cms_section_version_id`
                INNER JOIN `cms_page` `page` ON `page`.`id` = `section`.`cms_page_id` AND `page`.`version_id` = `section`.`cms_page_version_id`
                LEFT JOIN `cms_page_translation` `page_translation` ON `page_translation`.`cms_page_id` = `page`.`id`
                WHERE %s',
            'columns' => ['slot_translation.config'],
            'patterns' => self::CONTENT_PATTERNS,
        ],
        'snippet' => [
            'sql' => 'SELECT LOWER(HEX(`id`)) AS `id`, `translation_key` AS `label`, `value` AS `c0` FROM `snippet` WHERE %s',
            'columns' => ['value'],
            'patterns' => self::CONTENT_PATTERNS,
        ],
        'mail_template' => [
            'sql' => 'SELECT LOWER(HEX(`template`.`id`)) AS `id`, `type`.`technical_name` AS `label`, `translation`.`content_html` AS `c0`
                FROM `mail_template_translation` `translation`
                INNER JOIN `mail_template` `template` ON `template`.`id` = `translation`.`mail_template_id`
                LEFT JOIN `mail_template_type` `type` ON `type`.`id` = `template`.`mail_template_type_id`
                WHERE %s',
            'columns' => ['translation.content_html'],
            'patterns' => ['%<script%', '%javascript:%', '%<iframe%', '%http-equiv%', '%onerror=%', '%onload=%'],
        ],
        'setting' => [
            'sql' => 'SELECT `configuration_key` AS `id`, LOWER(HEX(`id`)) AS `hex`, `configuration_key` AS `label`, `configuration_value` AS `c0`
                FROM `system_config` WHERE `configuration_key` NOT LIKE :ownPrefix AND %s',
            'columns' => ['configuration_value'],
            'patterns' => ['%<script%', '%<iframe%', '%http-equiv%'],
        ],
    ];

    public function __construct(
        private readonly Connection $connection,
        private readonly CloudScanClient $client,
    ) {
    }

    public static function getName(): string
    {
        return 'content';
    }

    public function runsIn(string $mode): bool
    {
        return $mode === ScanService::MODE_FULL;
    }

    public function run(ScanRun $run): StageResult
    {
        $truncated = $this->scanCustomers($run);

        $entries = [];
        foreach (self::AREAS as $type => $area) {
            $truncated = $this->collect($type, $area, $entries) || $truncated;
        }

        $failure = $this->judge($run, $entries);
        if ($failure !== null) {
            return CloudScanClient::unavailable($failure, self::UNCHECKED);
        }

        return $truncated
            ? StageResult::done(\sprintf('More than %d matches in one area; only the first %d were checked', self::LIMIT, self::LIMIT), complete: false)
            : StageResult::done();
    }

    /** @param array<string, array{type: string, id: string, label: string, tags: list<string>}> $entries */
    private function judge(ScanRun $run, array $entries): ?string
    {
        if ($entries === []) {
            return null;
        }
        $domains = $this->domains();

        $batch = [];
        $bytes = 0;
        $batches = [];
        foreach ($entries as $entry) {
            $size = array_sum(array_map('strlen', $entry['tags']));
            if ($batch !== [] && (\count($batch) >= self::MAX_ENTRIES_PER_REQUEST || $bytes + $size > self::MAX_TAG_BYTES_PER_REQUEST)) {
                $batches[] = $batch;
                $batch = [];
                $bytes = 0;
            }
            $batch[] = $entry;
            $bytes += $size;
        }
        $batches[] = $batch;

        foreach ($batches as $batch) {
            $response = $this->client->site(['domains' => $domains, 'content' => $batch]);
            if ($response['outcome'] !== CloudClient::OK) {
                return $response['outcome'];
            }
            foreach ($response['findings'] as $finding) {
                $entry = $entries[$finding['key']] ?? null;
                if ($entry === null || !str_starts_with($finding['id'], 'content.')) {
                    continue;
                }
                $run->report(ScanFindingTexts::type($finding['id']), $finding['severity'], ScanFindingTexts::siteTitle($finding, $entry['type']),
                    $entry['type'], $entry['id'], $entry['label'] !== '' ? $entry['label'] : $entry['id'],
                    ['excerpt' => mb_substr((string) preg_replace('/\s+/u', ' ', $entry['tags'][0]), 0, 160)]);
            }
        }

        return null;
    }

    /**
     * @param array{sql: string, columns: list<string>, patterns: list<string>} $area
     * @param array<string, array{type: string, id: string, label: string, tags: list<string>}> $entries
     */
    private function collect(string $type, array $area, array &$entries): bool
    {
        [$condition, $params] = self::condition([$area['columns']], $area['patterns']);
        if ($type === 'setting') {
            $params['ownPrefix'] = 'Solu1Guard25.%';
        }
        $rows = $this->connection->fetchAllAssociative(\sprintf($area['sql'], $condition[0]) . ' LIMIT ' . self::ROW_LIMIT, $params);

        $count = 0;
        $truncated = \count($rows) >= self::ROW_LIMIT;
        foreach ($rows as $row) {
            $id = (string) $row['id'];
            if (preg_match('/^[A-Za-z0-9_.:-]{1,64}$/', $id) !== 1) {
                $id = (string) ($row['hex'] ?? '');
                if (preg_match('/^[a-f0-9]{32}$/', $id) !== 1) {
                    continue;
                }
            }
            $key = $type . ':' . $id;
            $tags = ContentTags::extract(...array_map('strval', array_filter([$row['c0'] ?? null, $row['c1'] ?? null], 'is_string')));
            if ($tags === []) {
                continue;
            }
            if (!isset($entries[$key])) {
                if ($count >= self::LIMIT) {
                    $truncated = true;
                    continue;
                }
                ++$count;
                $entries[$key] = ['type' => $type, 'id' => $id, 'label' => mb_substr(trim(mb_scrub((string) ($row['label'] ?? ''))), 0, 200), 'tags' => []];
            }
            if ($entries[$key]['label'] === '' && \is_string($row['label'] ?? null)) {
                $entries[$key]['label'] = mb_substr(trim(mb_scrub($row['label'])), 0, 200);
            }
            foreach ($tags as $tag) {
                if (\count($entries[$key]['tags']) < ContentTags::MAX_TAGS && !\in_array($tag, $entries[$key]['tags'], true)) {
                    $entries[$key]['tags'][] = $tag;
                }
            }
        }

        return $truncated;
    }

    /** @return list<string> */
    private function domains(): array
    {
        $hosts = [];
        foreach ($this->connection->fetchFirstColumn('SELECT DISTINCT `url` FROM `sales_channel_domain`') as $url) {
            $host = parse_url((string) $url, \PHP_URL_HOST);
            if (\is_string($host)) {
                $host = strtolower(rtrim($host, '.'));
                if (\strlen($host) <= 253 && preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/', $host) === 1) {
                    $hosts[$host] = true;
                }
            }
        }

        return \array_slice(array_keys($hosts), 0, self::MAX_DOMAINS);
    }

    private function scanCustomers(ScanRun $run): bool
    {
        [$conditions, $params] = self::condition(
            [['customer.first_name', 'customer.last_name', 'customer.company', 'customer.title'], ['address.first_name', 'address.last_name', 'address.company', 'address.street', 'address.city']],
            self::CUSTOMER_PATTERNS
        );
        $rows = $this->connection->fetchAllAssociative(vsprintf(
            'SELECT LOWER(HEX(`customer`.`id`)) AS `id`, CONCAT(`customer`.`email`, \' (\', `customer`.`first_name`, \' \', `customer`.`last_name`, \')\') AS `label`
             FROM `customer` WHERE %s
                OR EXISTS (SELECT 1 FROM `customer_address` `address` WHERE `address`.`customer_id` = `customer`.`id` AND (%s))',
            $conditions
        ) . ' LIMIT ' . self::LIMIT, $params);
        foreach ($rows as $row) {
            $run->report('stored_script_customer', 'medium', 'Customer data contains code (attack attempt)', 'customer', (string) $row['id'], (string) ($row['label'] ?? $row['id']));
        }

        return \count($rows) >= self::LIMIT;
    }

    /**
     * @param list<list<string>> $groups
     * @param list<string> $patterns
     *
     * @return array{0: list<string>, 1: array<string, string>}
     */
    private static function condition(array $groups, array $patterns): array
    {
        $params = [];
        foreach ($patterns as $i => $pattern) {
            $params["p$i"] = $pattern;
        }

        $conditions = [];
        foreach ($groups as $columns) {
            $parts = [];
            foreach ($columns as $column) {
                $quoted = implode('.', array_map(static fn (string $part): string => '`' . $part . '`', explode('.', $column)));
                foreach (array_keys($params) as $name) {
                    $parts[] = "$quoted LIKE :$name";
                }
            }
            $conditions[] = '(' . implode(' OR ', $parts) . ')';
        }

        return [$conditions, $params];
    }
}
