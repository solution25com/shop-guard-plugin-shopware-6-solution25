<?php declare(strict_types=1);

namespace Solu1Guard25\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;
use Solu1Guard25\ConfigLock\ConfigLockService;

final class Migration1766600000ConfigLockOptIn extends MigrationStep
{
    public function getCreationTimestamp(): int
    {
        return 1766600000;
    }

    public function update(Connection $connection): void
    {
        $secret = $_SERVER['APP_SECRET'] ?? $_ENV['APP_SECRET'] ?? getenv('APP_SECRET');
        if (\is_string($secret)) {
            ConfigLockService::seedOptIn($connection, $secret);
        }
    }

    public function updateDestructive(Connection $connection): void
    {
    }
}
