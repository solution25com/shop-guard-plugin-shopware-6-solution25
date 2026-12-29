<?php declare(strict_types=1);

namespace Solu1Guard25\Configuration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Validation\PreWriteValidationEvent;
use Solu1Guard25\License\InstallationId;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Rejects writes to this plugin's settings through the generic entity APIs
 * (/api/system-config, /api/_action/sync) for every Admin API caller, including
 * administrators: those writes bypass SystemConfigService, so they would skip
 * validation, auditing and alerts. The settings form and system:config:set use
 * SystemConfigService and are unaffected.
 */
final class SystemConfigWriteGuard implements EventSubscriberInterface
{
    public function __construct(private readonly Connection $connection)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [PreWriteValidationEvent::class => 'guard'];
    }

    public function guard(PreWriteValidationEvent $event): void
    {
        $source = $event->getContext()->getSource();
        if (!$source instanceof AdminApiSource) {
            return;
        }
        foreach ($event->getCommandsForEntity('system_config') as $command) {
            // Check both the key being written and the key currently stored under this id:
            // renaming or deleting a plugin row would otherwise remove a security setting.
            $keys = [$command->getPayload()['configuration_key'] ?? null];
            $id = $command->getPrimaryKey()['id'] ?? null;
            if (is_string($id)) {
                $keys[] = $this->connection->fetchOne('SELECT configuration_key FROM system_config WHERE id = :id', ['id' => $id]);
            }
            if (array_filter($keys, static fn ($key) => is_string($key) && InstallationId::isShopIdentityKey($key)) !== []) {
                throw new AccessDeniedHttpException('The shop ID cannot be changed over the Admin API.');
            }
            $protected = array_filter($keys, static fn ($key) => is_string($key) && \Solu1Guard25\ConfigLock\ConfigSchema::isProtectedKey($key));
            if ($protected !== []) {
                throw new AccessDeniedHttpException('Change Administration security settings through the settings page (/api/_action/system-config); entity API writes are not allowed. Only administrators may change them.');
            }
        }
    }
}
