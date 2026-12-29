<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Symfony\Component\Console\ConsoleEvents;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Delivers alerts queued by this process after the response was sent (FPM
 * kernel.terminate) or after a console command (e.g. plugin:install). A failure
 * here only leaves rows pending for the scheduled task.
 */
final class NotificationFlushSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly NotificationService $notifications,
        private readonly NotificationDispatcher $dispatcher,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::TERMINATE => ['flush', -100], ConsoleEvents::TERMINATE => ['flush', -100]];
    }

    public function flush(): void
    {
        if (!$this->notifications->hasPendingFromThisProcess()) {
            return;
        }
        try {
            $this->dispatcher->deliverDue(20);
        } catch (\Throwable) {
            // Rows stay pending; DeliverSecurityNotificationsTask retries them.
        }
    }
}
