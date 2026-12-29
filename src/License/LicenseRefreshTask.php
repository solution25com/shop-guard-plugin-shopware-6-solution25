<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

final class LicenseRefreshTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.license_refresh';
    }

    public static function getDefaultInterval(): int
    {
        return 3600;
    }
}
