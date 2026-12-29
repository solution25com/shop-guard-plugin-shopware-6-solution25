<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Doctrine\DBAL\Connection;

final class RecipientResolver
{
    public function __construct(
        private readonly Connection $connection,
        private readonly NotificationSettings $settings,
    ) {
    }

    /** @return list<string> */
    public function resolve(): array
    {
        return self::normalize([...$this->connection->fetchFirstColumn('SELECT email FROM user WHERE active = 1 AND admin = 1'), ...$this->explicit()]);
    }

    /** @return list<string> */
    public function explicit(): array
    {
        $server = $_SERVER['SOLUTION25_GUARD25_ALERT_EMAIL'] ?? $_ENV['SOLUTION25_GUARD25_ALERT_EMAIL'] ?? getenv('SOLUTION25_GUARD25_ALERT_EMAIL');
        $serverRecipients = \is_string($server) ? NotificationSettings::parseRecipients($server) : [];

        return self::normalize([...$serverRecipients, ...$this->settings->extraRecipients()]);
    }

    /**
     * @param array<mixed> $emails
     *
     * @return list<string>
     */
    private static function normalize(array $emails): array
    {
        $list = [];
        foreach ($emails as $email) {
            $email = strtolower(trim((string) $email));
            if (filter_var($email, \FILTER_VALIDATE_EMAIL) !== false) {
                $list[$email] = true;
            }
        }

        return array_keys($list);
    }
}
