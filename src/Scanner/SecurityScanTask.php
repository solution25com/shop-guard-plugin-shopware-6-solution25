<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

/** Daily full security scan; only runs when "automaticScans" is on. */
final class SecurityScanTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.scan_full';
    }

    public static function getDefaultInterval(): int
    {
        return 86400;
    }
}
