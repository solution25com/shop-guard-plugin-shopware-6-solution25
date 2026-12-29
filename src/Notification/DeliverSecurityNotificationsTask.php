<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

/** Retries and delivers outbox rows not sent at request/command end. */
final class DeliverSecurityNotificationsTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.deliver_notifications';
    }

    public static function getDefaultInterval(): int
    {
        return 300;
    }
}
