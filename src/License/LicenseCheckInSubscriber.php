<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\TerminateEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final class LicenseCheckInSubscriber implements EventSubscriberInterface
{
    private const DUE_AFTER_SECONDS = 3900;

    public function __construct(private readonly LicenseService $license)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::TERMINATE => ['checkIn', -200]];
    }

    public function checkIn(TerminateEvent $event): void
    {
        if (!$event->isMainRequest() || !str_starts_with($event->getRequest()->getPathInfo(), '/api/')) {
            return;
        }
        try {
            if ($this->license->checkInDue(self::DUE_AFTER_SECONDS)) {
                $this->license->checkIn();
            }
        } catch (\Throwable) {
        }
    }
}
