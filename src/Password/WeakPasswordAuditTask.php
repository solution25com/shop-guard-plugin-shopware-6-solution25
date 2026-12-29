<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

final class WeakPasswordAuditTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.weak_password_audit';
    }

    public static function getDefaultInterval(): int
    {
        return 3600;
    }
}
