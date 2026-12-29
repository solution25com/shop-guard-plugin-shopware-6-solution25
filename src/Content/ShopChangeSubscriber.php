<?php declare(strict_types=1);

namespace Solu1Guard25\Content;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\DataAbstractionLayer\Event\EntityWriteEvent;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\DeleteCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\InsertCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\UpdateCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\WriteCommand;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Scanner\ContentTags;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

final class ShopChangeSubscriber implements EventSubscriberInterface
{
    private const CONTENT = [
        ['cms_slot_translation', 'config', 'CMS element'],
        ['theme', 'config_values', 'Theme configuration'],
        ['mail_template_translation', 'content_html', 'Mail template'],
        ['product_translation', 'description', 'Product description'],
        ['product_translation', 'slot_config', 'Product layout override'],
        ['category_translation', 'description', 'Category description'],
        ['category_translation', 'slot_config', 'Category layout override'],
        ['landing_page_translation', 'slot_config', 'Landing page layout override'],
    ];

    public function __construct(
        private readonly Connection $connection,
        private readonly LoggerInterface $securityLogger,
        private readonly ActorResolver $actors,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [EntityWriteEvent::class => 'onWrite'];
    }

    public function onWrite(EntityWriteEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::ACTIVITY_LOG)) {
            return;
        }
        $records = [];
        try {
            foreach (self::CONTENT as [$entity, $column, $label]) {
                foreach ($event->getCommandsForEntity($entity) as $command) {
                    array_push($records, ...$this->content($entity, $column, $label, $command));
                }
            }
            foreach ($event->getCommandsForEntity('payment_method') as $command) {
                array_push($records, ...$this->paymentMethod($command));
            }
            foreach ($event->getCommandsForEntity('shipping_method') as $command) {
                array_push($records, ...$this->activeToggle('shipping_method', 'shop.shipping_method_changed', $command));
            }
            foreach ($event->getCommandsForEntity('sales_channel_domain') as $command) {
                array_push($records, ...$this->domain($command));
            }
            foreach ($event->getCommandsForEntity('sales_channel') as $command) {
                array_push($records, ...$this->salesChannel($command));
            }
            foreach ($event->getCommandsForEntity('system_config') as $command) {
                array_push($records, ...$this->systemConfig($command));
            }
        } catch (\Throwable) {
            return;
        }
        if ($records === []) {
            return;
        }
        $actor = $this->actors->resolve($event->getContext());
        $event->addSuccess(function () use ($records, $actor): void {
            foreach ($records as $record) {
                $this->securityLogger->warning('Shop-critical change', array_filter($record + [
                    'actor' => $actor['actor'], 'actor_id' => $actor['actor_id'], 'source' => $actor['source'],
                ], static fn ($v) => $v !== null && $v !== ''));
            }
        });
    }

    /** @return list<array<string, string>> */
    private function content(string $entity, string $column, string $label, WriteCommand $command): array
    {
        if ($command instanceof DeleteCommand || !array_key_exists($column, $command->getPayload())) {
            return [];
        }
        $new = (string) $command->getPayload()[$column];
        if ($new === '' || ContentTags::extract($new) === []) {
            return [];
        }
        $old =$command instanceof UpdateCommand ? (string) ($this->stored($entity, $column, $command->getPrimaryKey()) ?? '') : '';
        $added = ExecutableContentDiff::added($old, $new);
        if ($added === []) {
            return [];
        }
        $foreign = ExecutableContentDiff::foreignHosts($added, $this->ownHosts());

        return [[
            'event' => 'content.script_injected',
            'severity' => $foreign !== [] ? 'critical' : 'high',
            'target' => $label . ' (' . $entity . ')',
            'changes' => implode(' | ', array_map(static fn (string $tag) => mb_substr($tag, 0, 160), array_slice($added, 0, 10))),
            'new_value' => $foreign === [] ? null : implode(', ', array_slice($foreign, 0, 10)),
            'count' => (string) count($added),
        ]];
    }

    /** @return list<array<string, string>> */
    private function paymentMethod(WriteCommand $command): array
    {
        $payload = $command->getPayload();
        $pk = $command->getPrimaryKey();
        $old = isset($pk['id']) ? $this->connection->fetchAssociative('SELECT technical_name, handler_identifier, active FROM payment_method WHERE id = :id', ['id' => $pk['id']]) : false;
        $name = (string) (($payload['technical_name'] ?? null) ?: ($old['technical_name'] ?? '') ?: ($payload['handler_identifier'] ?? $old['handler_identifier'] ?? '?'));
        if ($command instanceof InsertCommand) {
            return [['event' => 'shop.payment_method_changed', 'severity' => 'high', 'target' => $name,
                'changes' => 'Payment method created' . (!empty($payload['active']) ? ' (active)' : ''), 'new_value' => (string) ($payload['handler_identifier'] ?? '')]];
        }
        if ($command instanceof DeleteCommand) {
            return $old ? [['event' => 'shop.payment_method_changed', 'severity' => 'medium', 'target' => $name, 'changes' => 'Payment method deleted']] : [];
        }
        if (!$old) {
            return [];
        }
        $records = [];
        if (array_key_exists('handler_identifier', $payload) && (string) $payload['handler_identifier'] !== (string) $old['handler_identifier']) {
            $records[] = ['event' => 'shop.payment_method_changed', 'severity' => 'critical', 'target' => $name, 'changes' => 'Payment handler changed',
                'old_value' => (string) $old['handler_identifier'], 'new_value' => (string) $payload['handler_identifier']];
        }
        if (array_key_exists('active', $payload) && (bool) $payload['active'] !== (bool) $old['active']) {
            $records[] = ['event' => 'shop.payment_method_changed', 'severity' => 'high', 'target' => $name, 'changes' => $payload['active'] ? 'Activated' : 'Deactivated'];
        }

        return $records;
    }

    /** @return list<array<string, string>> */
    private function activeToggle(string $table, string $event, WriteCommand $command): array
    {
        $payload = $command->getPayload();
        $pk = $command->getPrimaryKey();
        if (!$command instanceof UpdateCommand || !array_key_exists('active', $payload) || !isset($pk['id'])) {
            return [];
        }
        $old = $this->connection->fetchOne('SELECT active FROM `' . $table . '` WHERE id = :id', ['id' => $pk['id']]);
        if ($old === false || (bool) $old === (bool) $payload['active']) {
            return [];
        }

        return [['event' => $event, 'severity' => 'medium', 'target' => $this->label($table, (string) $pk['id']), 'changes' => $payload['active'] ? 'Activated' : 'Deactivated']];
    }

    /** @return list<array<string, string>> */
    private function domain(WriteCommand $command): array
    {
        $payload = $command->getPayload();
        $pk = $command->getPrimaryKey();
        $old = isset($pk['id']) ? $this->connection->fetchOne('SELECT url FROM sales_channel_domain WHERE id = :id', ['id' => $pk['id']]) : false;
        if ($command instanceof InsertCommand) {
            return [['event' => 'shop.domain_changed', 'severity' => 'critical', 'changes' => 'Domain added', 'new_value' => (string) ($payload['url'] ?? '')]];
        }
        if ($command instanceof DeleteCommand) {
            return $old !== false ? [['event' => 'shop.domain_changed', 'severity' => 'high', 'changes' => 'Domain removed', 'old_value' => (string) $old]] : [];
        }
        if (array_key_exists('url', $payload) && $old !== false && (string) $old !== (string) $payload['url']) {
            return [['event' => 'shop.domain_changed', 'severity' => 'critical', 'changes' => 'Domain changed', 'old_value' => (string) $old, 'new_value' => (string) $payload['url']]];
        }

        return [];
    }

    /** @return list<array<string, string>> */
    private function salesChannel(WriteCommand $command): array
    {
        $payload = $command->getPayload();
        $pk = $command->getPrimaryKey();
        if (!$command instanceof UpdateCommand || !isset($pk['id'])) {
            return [];
        }
        $records = $this->activeToggle('sales_channel', 'shop.sales_channel_changed', $command);
        if (array_key_exists('access_key', $payload)) {
            $stored = $this->connection->fetchOne('SELECT access_key FROM sales_channel WHERE id = :id', ['id' => $pk['id']]);
            if ($stored !== (string) $payload['access_key']) {
                $records[] = ['event' => 'shop.sales_channel_changed', 'severity' => 'high', 'target' => $this->label('sales_channel', (string) $pk['id']), 'changes' => 'Store API access key changed'];
            }
        }

        return $records;
    }

    /** @return list<array<string, string>> */
    private function systemConfig(WriteCommand $command): array
    {
        $payload = $command->getPayload();
        $pk = $command->getPrimaryKey();
        $old = isset($pk['id']) ? $this->connection->fetchAssociative(
            'SELECT configuration_key, configuration_value, LOWER(HEX(sales_channel_id)) AS sales_channel_id FROM system_config WHERE id = :id',
            ['id' => $pk['id']]
        ) : false;
        $key = trim((string) ($payload['configuration_key'] ?? ($old !== false ? $old['configuration_key'] : '')));
        if (!MailSettingsSubscriber::isMonitored($key)) {
            return [];
        }
        $oldValue = $old !== false ? self::configValue($old['configuration_value']) : null;
        $newValue = match (true) {
            $command instanceof DeleteCommand => null,
            array_key_exists('configuration_value', $payload) => self::configValue($payload['configuration_value']),
            default => $oldValue,
        };
        if (json_encode($oldValue) === json_encode($newValue)) {
            return [];
        }
        $salesChannel = $payload['sales_channel_id'] ?? null;
        $salesChannel = \is_string($salesChannel) && $salesChannel !== '' ? bin2hex($salesChannel) : ($old !== false && \is_string($old['sales_channel_id']) ? $old['sales_channel_id'] : null);

        return [array_map(static fn (mixed $v): string => (string) $v, array_filter(
            MailSettingsSubscriber::record($key, $salesChannel, $oldValue, $newValue) + ['method' => 'entity API'],
            static fn ($v) => $v !== null && $v !== ''
        ))];
    }

    private static function configValue(mixed $stored): mixed
    {
        if (!\is_string($stored) || $stored === '') {
            return null;
        }
        $decoded = json_decode($stored, true);

        return \is_array($decoded) && array_key_exists('_value', $decoded) ? $decoded['_value'] : null;
    }

    private function label(string $table, string $id): string
    {
        $name = null;
        if (in_array($table, ['sales_channel', 'shipping_method'], true)) {
            $name = $this->connection->fetchOne(
                'SELECT name FROM `' . $table . '_translation` WHERE `' . $table . '_id` = :id AND name IS NOT NULL ORDER BY created_at LIMIT 1',
                ['id' => $id]
            );
        }

        return (is_string($name) && $name !== '' ? $name . ' · ' : '') . bin2hex($id);
    }

    /** @param array<string, string> $pk */
    private function stored(string $table, string $column, array $pk): ?string
    {
        if ($pk === []) {
            return null;
        }
        $where = implode(' AND ', array_map(static fn (string $c) => '`' . $c . '` = :' . $c, array_keys($pk)));
        $value = $this->connection->fetchOne('SELECT `' . $column . '` FROM `' . $table . '` WHERE ' . $where, $pk);

        return is_string($value) ? $value : null;
    }

    /** @return list<string> */
    private function ownHosts(): array
    {
        $hosts = [];
        foreach ($this->connection->fetchFirstColumn('SELECT url FROM sales_channel_domain') as $url) {
            $host = parse_url((string) $url, PHP_URL_HOST);
            if (is_string($host)) {
                $hosts[] = strtolower($host);
            }
        }

        return array_values(array_unique($hosts));
    }
}
