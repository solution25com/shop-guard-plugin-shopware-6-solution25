<?php declare(strict_types=1);

namespace Solu1Guard25\Retention;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

final class CleanupSecurityDataTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.cleanup';
    }

    public static function getDefaultInterval(): int
    {
        return 86400;
    }
}
