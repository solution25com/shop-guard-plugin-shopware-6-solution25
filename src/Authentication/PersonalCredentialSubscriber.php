<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication;

use Psr\Log\LoggerInterface;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Doctrine\DBAL\Connection;
use Shopware\Core\PlatformRequest;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class PersonalCredentialSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly SystemConfigService $config,
        private readonly LoggerInterface $logger,
        private readonly Connection $connection,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => ['onRequest', 0], KernelEvents::CONTROLLER => ['rejectExistingToken', -11], KernelEvents::RESPONSE => 'rejectNewRequiredUserToken'];
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::TWO_FACTOR)) {
            return;
        }
        $request = $event->getRequest();
        if (!$event->isMainRequest()
            || !$request->isMethod('POST')
            || $request->getPathInfo() !== '/api/oauth/token'
            || $request->request->get('grant_type') !== 'client_credentials'
            || !$this->config->getBool('Solu1Guard25.config.blockPersonalApiKeys')
        ) {
            return;
        }

        $clientId = $request->request->get('client_id');
        if (is_string($clientId) && PersonalCredentialPolicy::isPersonalClient($clientId)) {
            try {
                $this->logger->info('Solu1Guard25 security event', [
                    'event' => 'personal_api_key.rejected',
                    'client_ip' => $request->getClientIp(),
                    'method' => 'client_credentials',
                ]);
            } catch (\Throwable) {
                // Policy enforcement must survive audit transport failure.
            }
            $event->setResponse(new JsonResponse(
                ['error' => 'access_denied'],
                403,
                ['Cache-Control' => 'no-store']
            ));
        }
    }

    public function rejectExistingToken(ControllerEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::TWO_FACTOR)) {
            return;
        }
        $request = $event->getRequest();
        $clientId = $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_CLIENT_ID);
        if (!$event->isMainRequest() || !is_string($clientId) || !PersonalCredentialPolicy::isPersonalClient($clientId)) return;
        $mode = $this->config->getString('Solu1Guard25.config.twoFactorMode');
        $context = $request->attributes->get(PlatformRequest::ATTRIBUTE_CONTEXT_OBJECT);
        $source = $context instanceof \Shopware\Core\Framework\Context ? $context->getSource() : null;
        $required = $mode === 'required' || ($mode === 'required_admins' && $source instanceof \Shopware\Core\Framework\Api\Context\AdminApiSource && $source->isAdmin());
        if ($required || $this->config->getBool('Solu1Guard25.config.blockPersonalApiKeys')) {
            $this->logger->warning('Personal API token rejected', ['event' => 'personal_api_key.rejected', 'client_ip' => $request->getClientIp(), 'method' => 'bearer']);
            throw new \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException('Personal API authentication is disabled by security policy.');
        }
    }

    public function rejectNewRequiredUserToken(ResponseEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::TWO_FACTOR)) {
            return;
        }
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$event->getResponse()->isSuccessful() || $request->attributes->get('_route') !== 'api.oauth.token'
            || $request->request->get('grant_type') !== 'client_credentials') return;
        $clientId = $request->request->get('client_id');
        if (!is_string($clientId) || !PersonalCredentialPolicy::isPersonalClient($clientId)) return;
        $mode = $this->config->getString('Solu1Guard25.config.twoFactorMode');
        $required = $mode === 'required';
        if ($mode === 'required_admins') {
            $required = (bool) $this->connection->fetchOne('SELECT user.admin FROM user_access_key INNER JOIN user ON user.id = user_access_key.user_id WHERE user_access_key.access_key = :key', ['key' => $clientId]);
        }
        if ($required) {
            $this->logger->warning('Personal API authentication rejected', ['event' => 'personal_api_key.rejected', 'method' => 'client_credentials', 'client_ip' => $request->getClientIp()]);
            $event->setResponse(new JsonResponse(['error' => 'access_denied'], 403, ['Cache-Control' => 'no-store']));
        }
    }
}
