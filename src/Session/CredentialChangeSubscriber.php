<?php declare(strict_types=1);

namespace Solu1Guard25\Session;

use Shopware\Core\Framework\DataAbstractionLayer\Event\EntityWrittenEvent;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\User\UserEvents;
use Solu1Guard25\Monitoring\ActorResolver;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RequestStack;

final class CredentialChangeSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly SessionService $sessions,
        private readonly ActorResolver $actors,
        private readonly RequestStack $requests,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [UserEvents::USER_WRITTEN_EVENT => 'onUserWritten'];
    }

    public function onUserWritten(EntityWrittenEvent $event): void
    {
        foreach ($event->getPayloads() as $payload) {
            $id = $payload['id'] ?? null;
            if (!isset($payload['password']) || !is_string($id) || !Uuid::isValid($id)) {
                continue;
            }
            $this->sessions->endAfterCredentialChange($id, 'password changed', null, $this->actors->resolve($event->getContext()),
                $this->requests->getMainRequest()?->getClientIp());
        }
    }
}
