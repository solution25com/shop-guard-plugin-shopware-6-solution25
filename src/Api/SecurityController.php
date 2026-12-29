<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Solu1Guard25\Authentication\LoginAttemptStore;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class SecurityController
{
    public function __construct(
        private readonly Connection $connection,
        private readonly LoginAttemptStore $attempts,
        private readonly LoggerInterface $logger,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/locks', name: 'api.action.s25_guard25.locks', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function locks(): JsonResponse
    {
        return $this->json(['data' => $this->attempts->activeLocks($this->now())]);
    }

    #[Route(path: '/api/_action/s25-guard25/lock/remove', name: 'api.action.s25_guard25.lock_remove', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function removeLock(Request $request, Context $context): JsonResponse
    {
        $input = $request->request->get('ip');
        $ip = is_string($input) ? LoginAttemptStore::normalizeKey($input) : null;
        if ($ip === null) {
            throw new BadRequestHttpException('Invalid IP address');
        }
        $removed = $this->attempts->unlock($ip);
        if ($removed) {
            $source = $context->getSource();
            $this->logger->info('Solu1Guard25 security event', array_filter([
                'event' => 'admin_login.ip_lock_removed',
                'client_ip' => $ip,
                'actor_id' => $source instanceof AdminApiSource ? $source->getUserId() : null,
                'result' => 'manual',
            ]));
        }

        return $this->json(['removed' => $removed]);
    }

    #[Route(path: '/api/_action/s25-guard25/audit', name: 'api.action.s25_guard25.audit', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function audit(Request $request): JsonResponse
    {
        $limit = max(1, min(100, $request->query->getInt('limit', 50)));
        $before = $request->query->getInt('before', PHP_INT_MAX);
        $event = $request->query->get('event');
        $params = ['before' => $before];
        $sql = 'SELECT id, event, occurred_at, context FROM s25_guard25_audit WHERE id < :before';
        if (is_string($event) && preg_match('/^[a-z0-9_.]{1,100}$/D', $event)) {
            $sql .= ' AND event LIKE :event';
            $params['event'] = addcslashes($event, '%_\\') . '%';
        }
        $rows = $this->connection->fetchAllAssociative($sql . ' ORDER BY id DESC LIMIT ' . $limit, $params);
        foreach ($rows as &$row) {
            $row['id'] = (int) $row['id'];
            $row['context'] = json_decode((string) $row['context'], true) ?: [];
        }
        unset($row);

        return $this->json(['data' => $rows]);
    }

    #[Route(path: '/api/_action/s25-guard25/user-status', name: 'api.action.s25_guard25.user_status', methods: ['POST'], defaults: ['_acl' => ['user:read']])]
    public function userStatus(Request $request): JsonResponse
    {
        $ids = $request->request->all('ids');
        if (count($ids) > 100) {
            throw new BadRequestHttpException('Maximum 100 users per request');
        }
        foreach ($ids as $id) {
            if (!is_string($id) || !\Shopware\Core\Framework\Uuid\Uuid::isValid($id)) {
                throw new BadRequestHttpException('Invalid user identifier');
            }
        }
        if ($ids === []) {
            return $this->json(['data' => []]);
        }
        $rows = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(user_id)) AS user_id, enabled, grace_deadline FROM s25_guard25_2fa WHERE user_id IN (:ids)',
            ['ids' => array_map(\Shopware\Core\Framework\Uuid\Uuid::fromHexToBytes(...), $ids)],
            ['ids' => \Doctrine\DBAL\ArrayParameterType::BINARY]
        );

        return $this->json(['data' => array_map(static fn (array $r) => [
            'user_id' => $r['user_id'], 'enabled' => (bool) $r['enabled'], 'grace_deadline' => $r['grace_deadline'],
        ], $rows)]);
    }

    private function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }

    private function json(array $data): JsonResponse
    {
        return new JsonResponse($data, 200, ['Cache-Control' => 'no-store']);
    }
}
