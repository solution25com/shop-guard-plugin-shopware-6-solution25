<?php declare(strict_types=1);

namespace Solu1Guard25\Lifecycle;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\DeleteCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Validation\PreWriteValidationEvent;
use Shopware\Core\Framework\Plugin\Event\PluginLifecycleEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPreDeactivateEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPreUninstallEvent;
use Shopware\Core\Framework\Plugin\Event\PluginPreUpdateEvent;
use Solu1Guard25\ConfigLock\ConfigurationLockedException;
use Solu1Guard25\Monitoring\ActorResolver;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Protects the security plugin itself against lifecycle operations from the Administration / Admin API (P2.4).
 * Always active and independent of the configuration lock. Server-side CLI lifecycle stays available.
 *
 * Covered: deactivate/uninstall/update (core pre-lifecycle events, any HTTP caller), extension store routes
 * (deactivate, uninstall, remove, update, download), extension uploads that contain the plugin folder, and generic
 * DAL writes/deletes of the plugin's `plugin` row (e.g. PATCH /api/plugin/{id} {"active": false}), which core does not
 * route through the lifecycle and which runtime_extension_management does not cover.
 *
 * Limitation: once the plugin is no longer loaded (files or database changed on the server) it cannot protect itself.
 */
final class PluginLifecycleGuard implements EventSubscriberInterface
{
    public const PLUGIN = 'Solu1Guard25';
    private const ROUTES = ['api.extension.deactivate' => 'deactivated', 'api.extension.uninstall' => 'uninstalled', 'api.extension.remove' => 'removed',
        'api.extension.update' => 'updated', 'api.extension.download' => 'replaced'];

    public function __construct(
        private readonly Connection $connection,
        private readonly RequestStack $requests,
        private readonly LoggerInterface $securityLogger,
        private readonly ActorResolver $actors,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::CONTROLLER => ['onController', -20],
            PluginPreDeactivateEvent::class => 'onPreDeactivate',
            PluginPreUninstallEvent::class => 'onPreUninstall',
            PluginPreUpdateEvent::class => 'onPreUpdate',
            PreWriteValidationEvent::class => 'onPreWrite',
        ];
    }

    public function onController(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        $route = (string) $request->attributes->get('_route');
        if (!$event->isMainRequest()) {
            return;
        }
        // Core resolves the name with a case-insensitive collation (review finding P1-1).
        if (isset(self::ROUTES[$route]) && strcasecmp((string) $request->attributes->get('technicalName'), self::PLUGIN) === 0) {
            $this->block(self::ROUTES[$route], $route);
        }
        if (in_array($route, ['api.plugin.create', 'api.plugin.update', 'api.plugin.delete'], true)) {
            $this->block($route === 'api.plugin.delete' ? 'deleted' : 'modified', 'entity api: plugin rows');
        }
        if ($route === 'api.extension.upload') {
            $file = $request->files->get('file');
            if ($file instanceof UploadedFile && $this->archiveContainsPlugin($file->getPathname())) {
                $this->block('replaced', 'upload');
            }
        }
    }

    public function onPreDeactivate(PluginPreDeactivateEvent $event): void
    {
        $this->onLifecycle($event, 'deactivated');
    }

    public function onPreUninstall(PluginPreUninstallEvent $event): void
    {
        $this->onLifecycle($event, 'uninstalled');
    }

    public function onPreUpdate(PluginPreUpdateEvent $event): void
    {
        $this->onLifecycle($event, 'updated');
    }

    public function onPreWrite(PreWriteValidationEvent $event): void
    {
        if (!$event->getContext()->getSource() instanceof AdminApiSource) {
            return; // core lifecycle and refresh write with the system scope
        }
        $commands = $event->getCommandsForEntity('plugin');
        if ($commands === []) {
            return;
        }
        // The generic entity and sync APIs are never used by the Administration for plugins; a decoy row (e.g. another
        // name with this plugin's base class and installed_at NULL, loaded first by the kernel) would unload the
        // security plugin on the next container build (review finding P0-2). Core's lifecycle service writes plugin
        // rows with the caller's context too, so only these generic routes are refused for every plugin row.
        $controller = (string) $this->requests->getMainRequest()?->attributes->get('_controller');
        $route = (string) $this->requests->getMainRequest()?->attributes->get('_route');
        if (str_starts_with($controller, \Shopware\Core\Framework\Api\Controller\ApiController::class . '::') || $route === 'api.action.sync') {
            $this->block('modified', 'entity api: plugin rows');
        }
        $own = $this->connection->fetchAssociative('SELECT id, name, base_class, path, autoload, managed_by_composer FROM plugin WHERE name = :n', ['n' => self::PLUGIN]);
        foreach ($commands as $command) {
            $id = $command->getPrimaryKey()['id'] ?? null;
            $payload = $command->getPayload();
            $class = ltrim((string) ($payload['base_class'] ?? ''), '\\');
            $isOwnRow = $own !== false && $id === $own['id'];
            if ($isOwnRow && $command instanceof \Shopware\Core\Framework\DataAbstractionLayer\Write\Command\UpdateCommand && $this->isMetadataRefresh($payload, $own)) {
                continue; // core's extension list refresh (version, label, upgrade info) of this plugin's own row
            }
            if ($isOwnRow || strcasecmp((string) ($payload['name'] ?? ''), self::PLUGIN) === 0
                || strcasecmp($class, 'Solu1Guard25\\Solu1Guard25') === 0) {
                $this->block($command instanceof DeleteCommand ? 'deleted' : 'modified', 'entity api');
            }
        }
    }

    /**
     * PluginService::refreshPlugins (extension list refresh, uploads) upserts every plugin row with the admin context.
     * Allowed for this plugin's own row only when its identity is unchanged and its state is not touched.
     *
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $own
     */
    private function isMetadataRefresh(array $payload, array $own): bool
    {
        if (array_key_exists('active', $payload) || array_key_exists('installed_at', $payload)) {
            return false;
        }
        foreach (['name', 'base_class', 'path'] as $field) {
            if (array_key_exists($field, $payload) && (string) $payload[$field] !== (string) $own[$field]) {
                return false;
            }
        }
        if (array_key_exists('managed_by_composer', $payload) && (int) (bool) $payload['managed_by_composer'] !== (int) $own['managed_by_composer']) {
            return false;
        }
        if (array_key_exists('autoload', $payload)
            && json_decode((string) $payload['autoload'], true) != json_decode((string) $own['autoload'], true)) {
            return false;
        }

        return true;
    }

    private function onLifecycle(PluginLifecycleEvent $event, string $operation): void
    {
        if ($event->getPlugin()->getName() === self::PLUGIN && $this->requests->getMainRequest() !== null) {
            $this->block($operation, 'lifecycle');
        }
    }

    private function block(string $operation, string $via): never
    {
        $actor = $this->actors->resolve();
        $this->securityLogger->critical('Security plugin lifecycle operation blocked', array_filter([
            'event' => 'plugin.lifecycle_blocked', 'extension' => self::PLUGIN, 'result' => $operation . ' (' . $via . ')',
            'actor' => $actor['actor'] ?? null, 'actor_id' => $actor['actor_id'] ?? null, 'source' => $actor['source'] ?? null,
            'client_ip' => $this->requests->getMainRequest()?->getClientIp(), 'severity' => 'high',
        ], static fn ($v) => $v !== null && $v !== ''));

        throw ConfigurationLockedException::lifecycle($operation);
    }

    private function archiveContainsPlugin(string $path): bool
    {
        if (!class_exists(\ZipArchive::class)) {
            return false;
        }
        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) {
            return false;
        }
        try {
            for ($i = 0; $i < $zip->numFiles; ++$i) {
                $name = ltrim((string) $zip->getNameIndex($i), './');
                if (stripos($name, self::PLUGIN . '/') === 0) {
                    return true;
                }
                // Another folder name carrying this plugin's class (composer.json at the plugin root).
                if (substr_count($name, '/') === 1 && str_ends_with(strtolower($name), '/composer.json')) {
                    $composer = json_decode((string) $zip->getFromIndex($i, 1048576), true);
                    $class = is_array($composer) ? ltrim((string) ($composer['extra']['shopware-plugin-class'] ?? ''), '\\') : '';
                    if (!is_array($composer) || strcasecmp($class, 'Solu1Guard25\\Solu1Guard25') === 0) {
                        return true; // unreadable plugin manifests are refused as well (fail closed)
                    }
                }
            }
        } finally {
            $zip->close();
        }

        return false;
    }
}
