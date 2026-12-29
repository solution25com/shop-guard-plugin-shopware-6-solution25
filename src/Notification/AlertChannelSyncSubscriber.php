<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Shopware\Core\System\SystemConfig\Event\SystemConfigChangedEvent;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\License\LicenseService;
use Symfony\Component\Console\ConsoleEvents;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Contracts\Service\ResetInterface;

final class AlertChannelSyncSubscriber implements EventSubscriberInterface, ResetInterface
{
    private const PREFIX = 'Solu1Guard25.config.';

    private bool $changed = false;

    public function __construct(
        private readonly LicenseService $license,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            SystemConfigChangedEvent::class => 'onChanged',
            KernelEvents::TERMINATE => ['sync', -205],
            ConsoleEvents::TERMINATE => ['sync', -205],
        ];
    }

    public function onChanged(SystemConfigChangedEvent $event): void
    {
        if ($event->getSalesChannelId() === null && \in_array(substr($event->getKey(), \strlen(self::PREFIX)), AlertChannels::SETTINGS, true)
            && str_starts_with($event->getKey(), self::PREFIX)) {
            $this->changed = true;
        }
    }

    public function sync(): void
    {
        if (!$this->changed) {
            return;
        }
        $this->changed = false;
        try {
            if ($this->entitlements->allows(Feature::ALERT_CHANNELS)) {
                $this->license->checkIn();
            }
        } catch (\Throwable) {
        }
    }

    public function reset(): void
    {
        $this->changed = false;
    }
}
