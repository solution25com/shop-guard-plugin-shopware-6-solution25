<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

/** Hourly quick scan of changed files; only runs when "automaticScans" is on. */
final class QuickScanTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.scan_quick';
    }

    public static function getDefaultInterval(): int
    {
        return 3600;
    }
}
