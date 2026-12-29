<?php declare(strict_types=1);

namespace Solu1Guard25\Configuration;

use Shopware\Core\System\SystemConfig\Event\BeforeSystemConfigChangedEvent;
use Shopware\Core\System\SystemConfig\Event\SystemConfigDomainLoadedEvent;
use Solu1Guard25\ConfigLock\ConfigSchema;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

final class SensitiveSettingSubscriber implements EventSubscriberInterface
{
    /** @var list<string>|null */
    private ?array $keys = null;

    public function __construct(
        private readonly ConfigSchema $schema,
        private readonly SensitiveSettingCipher $cipher,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            BeforeSystemConfigChangedEvent::class => ['encrypt', -1000],
            SystemConfigDomainLoadedEvent::class => ['hide', -1000],
        ];
    }

    public function encrypt(BeforeSystemConfigChangedEvent $event): void
    {
        $value = $event->getValue();
        if (!$this->isSensitive($event->getKey()) || !\is_string($value) || trim($value) === '' || SensitiveSettingCipher::isEncrypted($value)) {
            return;
        }
        $event->setValue($this->cipher->encrypt(trim($value)));
    }

    public function hide(SystemConfigDomainLoadedEvent $event): void
    {
        $config = $event->getConfig();
        $visible = array_filter($config, fn (int|string $key): bool => !$this->isSensitive((string) $key), \ARRAY_FILTER_USE_KEY);
        if (\count($visible) !== \count($config)) {
            $event->setConfig($visible);
        }
    }

    public function isSensitive(string $key): bool
    {
        return \in_array(strtolower(trim($key)), $this->keys(), true);
    }

    /** @return list<string> */
    private function keys(): array
    {
        if ($this->keys === null) {
            $keys = [];
            foreach ($this->schema->fields() as $field) {
                if ($field['sensitive']) {
                    $keys[] = strtolower((string) $field['key']);
                }
            }
            $this->keys = $keys;
        }

        return $this->keys;
    }
}
