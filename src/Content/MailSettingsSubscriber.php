<?php declare(strict_types=1);

namespace Solu1Guard25\Content;

use Psr\Log\LoggerInterface;
use Shopware\Core\System\SystemConfig\Event\BeforeSystemConfigMultipleChangedEvent;
use Shopware\Core\System\SystemConfig\Event\SystemConfigChangedEvent;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Monitoring\ActorResolver;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

final class MailSettingsSubscriber implements EventSubscriberInterface
{
    private const MONITORED_PREFIX = 'core.mailerSettings.';
    private const MONITORED_KEYS = ['core.basicInformation.email'];
    private const SECRET_KEYS = ['core.mailerSettings.password'];
    private const CRITICAL_KEYS = ['core.mailerSettings.host', 'core.mailerSettings.emailAgent', 'core.mailerSettings.deliveryAddress', 'core.mailerSettings.senderAddress', 'core.basicInformation.email'];

    /** @var array<string, mixed> */
    private array $before = [];

    public function __construct(
        private readonly LoggerInterface $securityLogger,
        private readonly ActorResolver $actors,
        private readonly SystemConfigService $config,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            BeforeSystemConfigMultipleChangedEvent::class => ['capture', 90],
            SystemConfigChangedEvent::class => 'changed',
        ];
    }

    public static function isMonitored(string $key): bool
    {
        return in_array($key, self::MONITORED_KEYS, true) || str_starts_with($key, self::MONITORED_PREFIX);
    }

    /** @return array<string, ?string> */
    public static function record(string $key, ?string $salesChannelId, mixed $old, mixed $new): array
    {
        $secret = in_array($key, self::SECRET_KEYS, true);
        $text = static fn (mixed $v): ?string => $v === null ? null : (is_bool($v) ? ($v ? 'on' : 'off') : (is_scalar($v) ? (string) $v : (string) json_encode($v)));

        return [
            'event' => 'shop.setting_changed',
            'setting' => $key . ($salesChannelId ? ' (sales channel ' . $salesChannelId . ')' : ''),
            'severity' => in_array($key, self::CRITICAL_KEYS, true) || $secret ? 'critical' : 'high',
            'old_value' => $secret ? null : $text($old),
            'new_value' => $secret ? null : $text($new),
            'changes' => $secret ? 'Secret value changed (not recorded)' : null,
        ];
    }

    public function capture(BeforeSystemConfigMultipleChangedEvent $event): void
    {
        foreach (array_keys($event->getConfig()) as $key) {
            $key = trim((string) $key);
            if (self::isMonitored($key)) {
                $this->before[$event->getSalesChannelId() . '|' . $key] = $this->config->get($key, $event->getSalesChannelId());
            }
        }
    }

    public function changed(SystemConfigChangedEvent $event): void
    {
        $key = $event->getKey();
        if (!self::isMonitored($key)) {
            return;
        }
        $slot = $event->getSalesChannelId() . '|' . $key;
        $captured = array_key_exists($slot, $this->before);
        $old = $captured ? $this->before[$slot] : null;
        unset($this->before[$slot]);
        $new = $event->getValue();
        if (($captured && json_encode($old) === json_encode($new)) || !$this->entitlements->allows(Feature::ACTIVITY_LOG)) {
            return;
        }
        $actor = $this->actors->resolve();
        $this->securityLogger->warning('Shop-critical setting changed', array_filter(self::record($key, $event->getSalesChannelId(), $old, $new) + [
            'actor' => $actor['actor'],
            'actor_id' => $actor['actor_id'],
            'source' => $actor['source'],
        ], static fn ($v) => $v !== null && $v !== ''));
    }
}
