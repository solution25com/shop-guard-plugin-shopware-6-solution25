<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\PlatformRequest;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Session\SessionService;
use Solu1Guard25\Session\SessionStore;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class SessionController
{
    public function __construct(
        private readonly SessionService $sessions,
        private readonly SessionStore $store,
        private readonly ActorResolver $actors,
        private readonly Connection $connection,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/sessions', name: 'api.action.s25_guard25.sessions', methods: ['GET'])]
    public function mine(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($request, $context);

        return $this->json(['data' => $this->sessions->list($userId, $this->bearer($request))]);
    }

    #[Route(path: '/api/_action/s25-guard25/sessions/{sessionId}/end', name: 'api.action.s25_guard25.sessions.end', methods: ['POST'], requirements: ['sessionId' => '[0-9a-f]{32}'])]
    public function endMine(string $sessionId, Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($request, $context);
        if ($this->store->owner($sessionId) !== $userId) {
            throw new NotFoundHttpException('Session not found');
        }
        $this->sessions->endOne($userId, $sessionId, 'ended by the user', $this->actors->resolve($context), $request->getClientIp());

        return $this->json(['ended' => 1]);
    }

    #[Route(path: '/api/_action/s25-guard25/sessions/end-others', name: 'api.action.s25_guard25.sessions.end_others', methods: ['POST'])]
    public function endOthers(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($request, $context);
        $count = $this->sessions->endAll($userId, $this->bearer($request), 'other sessions ended by the user', $this->actors->resolve($context), $request->getClientIp());

        return $this->json(['ended' => $count]);
    }

    #[Route(path: '/api/_action/s25-guard25/sessions/user/{userId}', name: 'api.action.s25_guard25.sessions.user', methods: ['GET'], defaults: ['_acl' => ['user:read', 's25_guard25:read']])]
    public function forUser(string $userId, Request $request): JsonResponse
    {
        $userId = $this->existingUser($userId);

        return $this->json(['data' => $this->sessions->list($userId, $this->bearer($request))]);
    }

    #[Route(path: '/api/_action/s25-guard25/sessions/user/{userId}/end', name: 'api.action.s25_guard25.sessions.user_end', methods: ['POST'], defaults: ['_acl' => ['user:update']])]
    public function endForUser(string $userId, Request $request, Context $context): JsonResponse
    {
        $userId = $this->existingUser($userId);
        $source = $context->getSource();
        $targetAdmin = (bool) $this->connection->fetchOne('SELECT admin FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($userId)]);
        if ($targetAdmin && !($source instanceof AdminApiSource && $source->isAdmin())) {
            return $this->json(['error' => 'insufficient_privileges'], 403);
        }
        $actor = $this->actors->resolve($context);
        $sessionId = $request->request->get('sessionId');
        if ($sessionId !== null) {
            if (!is_string($sessionId) || $this->store->owner(strtolower($sessionId)) !== $userId) {
                throw new NotFoundHttpException('Session not found');
            }
            $this->sessions->endOne($userId, strtolower($sessionId), 'ended by another user', $actor, $request->getClientIp());

            return $this->json(['ended' => 1]);
        }
        $own = $source instanceof AdminApiSource && $source->getUserId() !== null && strtolower($source->getUserId()) === $userId;
        $count = $this->sessions->endAll($userId, $own ? $this->bearer($request) : null, $own ? 'other sessions ended by the user' : 'all sessions ended by another user',
            $actor, $request->getClientIp());

        return $this->json(['ended' => $count]);
    }

    private function currentUserId(Request $request, Context $context): string
    {
        $source = $context->getSource();
        if (!$source instanceof AdminApiSource || $source->getUserId() === null || $source->getIntegrationId() !== null
            || $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_CLIENT_ID) !== 'administration') {
            throw new AccessDeniedHttpException();
        }

        return strtolower($source->getUserId());
    }

    private function existingUser(string $userId): string
    {
        if (!Uuid::isValid($userId)) {
            throw new BadRequestHttpException('Invalid user identifier');
        }
        $userId = strtolower($userId);
        if ($this->connection->fetchOne('SELECT 1 FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($userId)]) === false) {
            throw new NotFoundHttpException('User not found');
        }

        return $userId;
    }

    private function bearer(Request $request): ?string
    {
        return preg_match('/^Bearer\s+(\S+)$/i', (string) $request->headers->get('Authorization', ''), $m) ? $m[1] : null;
    }

    private function json(array $data, int $status = 200): JsonResponse
    {
        return new JsonResponse($data, $status, ['Cache-Control' => 'no-store']);
    }
}
