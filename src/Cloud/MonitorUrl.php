<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Doctrine\DBAL\Connection;
use Shopware\Core\DevOps\Environment\EnvironmentHelper;
use Shopware\Core\Defaults;

final class MonitorUrl
{
    public function __construct(private readonly Connection $connection)
    {
    }

    public function get(): ?string
    {
        try {
            $urls = $this->connection->fetchFirstColumn(
                'SELECT `domain`.`url` FROM `sales_channel_domain` `domain`
                 INNER JOIN `sales_channel` `channel` ON `channel`.`id` = `domain`.`sales_channel_id`
                 WHERE `channel`.`type_id` = :type AND `channel`.`active` = 1
                 ORDER BY (`domain`.`url` LIKE \'https://%\') DESC, `channel`.`created_at` ASC, `domain`.`created_at` ASC',
                ['type' => hex2bin(Defaults::SALES_CHANNEL_TYPE_STOREFRONT)],
            );
        } catch (\Throwable) {
            $urls = [];
        }
        $urls[] = (string) EnvironmentHelper::getVariable('APP_URL', '');
        foreach ($urls as $url) {
            $normalized = self::normalize((string) $url);
            if ($normalized !== null) {
                return $normalized;
            }
        }

        return null;
    }

    private static function normalize(string $url): ?string
    {
        $url = trim($url);
        $parts = parse_url($url);
        if (!\is_array($parts) || !\in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true)
            || !isset($parts['host']) || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        $normalized = strtolower((string) $parts['scheme']) . '://' . strtolower((string) $parts['host'])
            . (isset($parts['port']) ? ':' . $parts['port'] : '') . rtrim((string) ($parts['path'] ?? ''), '/') . '/';

        return \strlen($normalized) <= 255 ? $normalized : null;
    }
}
