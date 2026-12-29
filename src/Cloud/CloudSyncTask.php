<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

final class CloudSyncTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.cloud_sync';
    }

    public static function getDefaultInterval(): int
    {
        return 300;
    }
}
