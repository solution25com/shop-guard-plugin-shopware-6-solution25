<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Solu1Guard25\Audit\SecurityEventRecorded;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\TerminateEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Contracts\Service\ResetInterface;

final class CloudSyncSubscriber implements EventSubscriberInterface, ResetInterface
{
    private const DUE_AFTER_SECONDS = 600;

    private bool $recorded = false;

    public function __construct(
        private readonly CloudSync $sync,
        private readonly ?OffsiteLogForwarder $forwarder = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            SecurityEventRecorded::class => 'onRecorded',
            KernelEvents::TERMINATE => ['onTerminate', -210],
        ];
    }

    public function onRecorded(SecurityEventRecorded $recorded): void
    {
        $this->recorded = true;
        if ($this->forwarder !== null && $recorded->auditId !== null && $recorded->event === 'configuration.changed'
            && ($recorded->context['setting'] ?? null) === OffsiteLogForwarder::SETTING && ($recorded->context['new_value'] ?? null) === 'off') {
            try {
                $this->forwarder->markFinalFlush($recorded->auditId);
            } catch (\Throwable) {
            }
        }
    }

    public function onTerminate(TerminateEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        try {
            if (str_starts_with($event->getRequest()->getPathInfo(), '/api/') && $this->sync->due(self::DUE_AFTER_SECONDS)) {
                $this->sync->run();
            } elseif ($this->recorded) {
                $this->sync->forwardLog();
            }
        } catch (\Throwable) {
        } finally {
            $this->recorded = false;
        }
    }

    public function reset(): void
    {
        $this->recorded = false;
    }
}
