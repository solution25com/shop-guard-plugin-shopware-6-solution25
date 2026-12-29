<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

/** Daily: ends saved Administration logins whose password was not checked against data breaches recently. */
final class PasswordRecheckTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'solution25_guard25.password_recheck';
    }

    public static function getDefaultInterval(): int
    {
        return 86400;
    }
}
