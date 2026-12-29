<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication;

final class LockoutDuration
{
    public static function minutes(int $failures, int $threshold, int $baseMinutes): int
    {
        if ($failures < $threshold) {
            return 0;
        }

        return $baseMinutes + ($failures - $threshold) * 30;
    }
}
