<?php declare(strict_types=1);

namespace Solu1Guard25\Network;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Api\Util\AccessKeyHelper;
use Shopware\Core\PlatformRequest;
use Solu1Guard25\Authentication\TwoFactor\AdminApiTwoFactorGate;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final class AdminAllowlistSubscriber implements EventSubscriberInterface
{
    private const ADMIN_ROUTES = ['administration.index', 'administration.plugin.index'];
    private const USER_GRANTS = ['password', 'refresh_token', 'authorization_code'];
    private const AUDIT_WINDOW_MINUTES = 10;

    public function __construct(
        private readonly AdminAllowlist $allowlist,
        private readonly LoggerInterface $securityLogger,
        private readonly Connection $connection,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['onRequest', 5],
            KernelEvents::CONTROLLER => ['onController', -5],
        ];
    }

    public function onRequest(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest()) {
            return;
        }
        $route = $request->attributes->get('_route');
        if (in_array($route, self::ADMIN_ROUTES, true)) {
            if ($this->allowlist->enforced() && !$this->allowlist->allows($request->getClientIp())) {
                $event->setResponse(new Response('The Administration is not reachable from this network.', 403, ['Content-Type' => 'text/plain; charset=UTF-8', 'Cache-Control' => 'no-store']));
            }

            return;
        }
        if ($request->getPathInfo() !== '/api/oauth/token' || !$request->isMethod('POST')) {
            return;
        }
        $grant = (string) $request->request->get('grant_type');
        $userCredential = in_array($grant, self::USER_GRANTS, true)
            || ($grant === 'client_credentials' && self::origin((string) $request->request->get('client_id')) === 'user');
        if (!$userCredential || !$this->allowlist->enforced() || $this->allowlist->allows($request->getClientIp())) {
            return;
        }
        $this->audit($request, 'token:' . $grant, $grant === 'refresh_token' ? 'high' : 'medium');
        $event->setResponse(new JsonResponse(
            ['error' => 'access_denied', 'error_description' => 'The Administration is not reachable from this network.', 'message' => 'The Administration is not reachable from this network.'],
            403,
            ['Cache-Control' => 'no-store']
        ));
    }

    public function onController(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$request->attributes->get('auth_required', true)) {
            return;
        }
        $userId = $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_USER_ID);
        $clientId = (string) $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_CLIENT_ID, '');
        $personalKey = $clientId !== '' && $clientId !== 'administration' && self::origin($clientId) === 'user';
        if ((!is_string($userId) && !$personalKey) || !$this->allowlist->enforced() || $this->allowlist->allows($request->getClientIp())) {
            return;
        }
        $this->audit($request, $personalKey ? 'personal_api_key' : 'api', 'high');
        $request->attributes->set(AdminApiTwoFactorGate::DENIED_ATTRIBUTE, 'network_not_allowed');
        $event->setController(static fn () => new JsonResponse(['error' => 'network_not_allowed'], 403, ['Cache-Control' => 'no-store']));
    }

    private static function origin(string $clientId): ?string
    {
        if ($clientId === '') {
            return null;
        }
        try {
            return AccessKeyHelper::getOrigin($clientId);
        } catch (\Throwable) {
            return null;
        }
    }

    private function audit(Request $request, string $method, string $severity): void
    {
        $ip = $request->getClientIp();
        try {
            $recent = $this->connection->fetchOne(
                "SELECT 1 FROM s25_guard25_audit WHERE event = 'admin_login.network_blocked' AND occurred_at > UTC_TIMESTAMP(3) - INTERVAL " . self::AUDIT_WINDOW_MINUTES . " MINUTE
                 AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.client_ip')) = :ip AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.method')) = :method LIMIT 1",
                ['ip' => (string) $ip, 'method' => $method]
            );
        } catch (\Throwable) {
            $recent = false;
        }
        if ($recent !== false) {
            return;
        }
        $this->securityLogger->warning('Administration access from a network outside the allowlist blocked', [
            'event' => 'admin_login.network_blocked',
            'client_ip' => $ip,
            'method' => $method,
            'path' => mb_substr($request->getPathInfo(), 0, 200),
            'severity' => $severity,
        ]);
    }
}
