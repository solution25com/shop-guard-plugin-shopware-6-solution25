<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Shopware\Core\Framework\App\Event\AppInstalledEvent;
use Shopware\Core\Framework\App\Event\AppUpdatedEvent;
use Shopware\Core\Framework\Plugin\Event\PluginLifecycleEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostActivateEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostInstallEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostUpdateEvent;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class ExtensionBaselineSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly FileBaseline $baseline,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            PluginPostInstallEvent::class => 'onPluginChanged',
            PluginPostUpdateEvent::class => 'onPluginChanged',
            PluginPostActivateEvent::class => 'onPluginChanged',
            AppInstalledEvent::class => 'onAppChanged',
            AppUpdatedEvent::class => 'onAppChanged',
        ];
    }

    public function onPluginChanged(PluginLifecycleEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::MALWARE_SCAN)) {
            return;
        }
        $path = $event->getPlugin()->getPath();
        if ($path !== null) {
            $this->accept($path);
        }
    }

    public function onAppChanged(AppInstalledEvent|AppUpdatedEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::MALWARE_SCAN)) {
            return;
        }
        $this->accept($event->getApp()->getPath());
    }

    private function accept(string $path): void
    {
        // Without a snapshot there is nothing to update: the first scan records everything anyway.
        if (!$this->baseline->isEmpty()) {
            $this->baseline->acceptDirectory($path);
        }
    }
}
