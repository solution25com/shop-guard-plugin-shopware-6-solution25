<?php declare(strict_types=1);

namespace Solu1Guard25\ConfigLock;

use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\License\InstallationId;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Request-level pre-check for core's system-config save routes. The batch route calls setMultiple() once per sales
 * channel, so a rejection inside a later scope could leave earlier scopes written. This guard inspects the whole
 * payload before the controller runs: any change to the plugin's namespace while locked rejects the entire request.
 * The authoritative check stays in ValidateSecurityConfiguration (under the named lock).
 */
final class ConfigLockRequestGuard implements EventSubscriberInterface
{
    private const ROUTES = ['api.action.core.save.system-config', 'api.action.core.save.system-config.batch'];

    public function __construct(
        private readonly ConfigLockService $lock,
        private readonly SystemConfigService $config,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        // After core authentication/ACL (-2 … -10 for ACL route checks) and the 2FA gate (-3).
        return [KernelEvents::CONTROLLER => ['check', -20]];
    }

    public function check(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !in_array($request->attributes->get('_route'), self::ROUTES, true)) {
            return;
        }
        $body = $request->request->all();
        $scopes = $request->attributes->get('_route') === 'api.action.core.save.system-config.batch'
            ? $body : [((string) $request->query->get('salesChannelId', '')) ?: 'null' => $body];
        $changed = false;
        foreach ($scopes as $scope => $values) {
            if (!is_array($values)) {
                continue;
            }
            foreach ($values as $key => $value) {
                if (InstallationId::isShopIdentityKey((string) $key)) {
                    throw new AccessDeniedHttpException('The shop ID cannot be changed over the Admin API.');
                }
                if (!ConfigSchema::isProtectedKey((string) $key)) {
                    continue;
                }
                if ($scope !== 'null' && $scope !== '') {
                    throw new BadRequestHttpException('Administration security settings must be global.');
                }
                // Non-canonical spellings always go to the authoritative subscriber (rejected there).
                $changed = $changed || !str_starts_with((string) $key, ConfigSchema::PREFIX) || $value !== $this->config->get((string) $key);
            }
        }
        if ($changed && $this->lock->enforced() && !$this->lock->state()->writable()) {
            $config = [];
            foreach ((array) ($scopes['null'] ?? []) as $key => $value) {
                if (ConfigSchema::isProtectedKey((string) $key)) {
                    $config[$key] = $value;
                }
            }
            $this->config->setMultiple($config);
        }
    }
}
