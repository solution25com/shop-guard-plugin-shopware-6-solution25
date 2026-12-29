<?php declare(strict_types=1);

namespace Solu1Guard25\Extension;

use Shopware\Core\Framework\App\AppEntity;
use Shopware\Core\Framework\App\Event\AppActivatedEvent;
use Shopware\Core\Framework\App\Event\AppDeactivatedEvent;
use Shopware\Core\Framework\App\Event\AppInstalledEvent;
use Shopware\Core\Framework\App\Event\AppUpdatedEvent;
use Shopware\Core\Framework\App\Event\PostAppDeletedEvent;
use Shopware\Core\Framework\Plugin\Event\PluginLifecycleEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostActivateEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostDeactivateEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostInstallEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostUninstallEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPostUpdateEvent;
use Solu1Guard25\Monitoring\ActorResolver;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Records extension lifecycle changes from Shopware's *post* events, which are
 * dispatched only after the operation succeeded (Administration, CLI and Admin
 * API all go through PluginLifecycleService / AppLifecycle). Failures never
 * break the lifecycle operation itself.
 */
final class ExtensionLifecycleSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly ExtensionInventory $inventory,
        private readonly ActorResolver $actors,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            PluginPostInstallEvent::class => 'onPluginInstalled',
            PluginPostActivateEvent::class => 'onPluginActivated',
            PluginPostDeactivateEvent::class => 'onPluginDeactivated',
            PluginPostUpdateEvent::class => 'onPluginUpdated',
            PluginPostUninstallEvent::class => 'onPluginUninstalled',
            AppInstalledEvent::class => 'onAppInstalled',
            AppUpdatedEvent::class => 'onAppUpdated',
            AppActivatedEvent::class => 'onAppActivated',
            AppDeactivatedEvent::class => 'onAppDeactivated',
            PostAppDeletedEvent::class => 'onAppDeleted',
        ];
    }

    public function onPluginInstalled(PluginPostInstallEvent $event): void
    {
        $this->plugin($event, 'installed', false);
    }

    public function onPluginActivated(PluginPostActivateEvent $event): void
    {
        $this->plugin($event, 'activated', true);
    }

    public function onPluginDeactivated(PluginPostDeactivateEvent $event): void
    {
        $this->plugin($event, 'deactivated', false);
    }

    public function onPluginUpdated(PluginPostUpdateEvent $event): void
    {
        $this->plugin($event, 'updated', $event->getPlugin()->getActive(), $event->getContext()->getUpdatePluginVersion(), $event->getContext()->getCurrentPluginVersion());
    }

    public function onPluginUninstalled(PluginPostUninstallEvent $event): void
    {
        $this->safely(fn () => $this->inventory->record('plugin', $event->getPlugin()->getName(), $event->getPlugin()->getLabel(), $event->getPlugin()->getVersion(),
            false, false, 'uninstalled', null, 'observed', $this->actors->resolve($event->getContext()->getContext())));
    }

    public function onAppInstalled(AppInstalledEvent $event): void
    {
        $this->app($event->getApp(), 'installed', $event->getContext());
    }

    public function onAppUpdated(AppUpdatedEvent $event): void
    {
        $this->app($event->getApp(), 'updated', $event->getContext());
    }

    public function onAppActivated(AppActivatedEvent $event): void
    {
        $this->app($event->getApp(), 'activated', $event->getContext());
    }

    public function onAppDeactivated(AppDeactivatedEvent $event): void
    {
        $this->app($event->getApp(), 'deactivated', $event->getContext());
    }

    public function onAppDeleted(PostAppDeletedEvent $event): void
    {
        $this->safely(fn () => $this->inventory->record('app', $event->appName, null, null, false, false, 'uninstalled', null, 'observed', $this->actors->resolve($event->getContext())));
    }

    private function plugin(PluginLifecycleEvent $event, string $action, bool $active, ?string $version = null, ?string $previous = null): void
    {
        $plugin = $event->getPlugin();
        $this->safely(fn () => $this->inventory->record('plugin', $plugin->getName(), $plugin->getLabel(), $version ?? $plugin->getVersion(),
            $active, true, $action, $previous, 'observed', $this->actors->resolve($event->getContext()->getContext())));
    }

    private function app(AppEntity $app, string $action, \Shopware\Core\Framework\Context $context): void
    {
        $this->safely(fn () => $this->inventory->record('app', $app->getName(), $app->getLabel(), $app->getVersion(),
            $action === 'deactivated' ? false : ($action === 'activated' ? true : $app->isActive()), true, $action, null, 'observed', $this->actors->resolve($context)));
    }

    private function safely(callable $record): void
    {
        try {
            $record();
        } catch (\Throwable) {
            // Monitoring must never break the lifecycle operation; reconciliation catches up.
        }
    }
}
