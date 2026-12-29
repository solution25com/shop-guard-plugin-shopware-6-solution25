<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Doctrine\DBAL\Connection;
use Shopware\Core\PlatformRequest;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Notification\Alert;
use Solu1Guard25\Notification\NotificationDispatcher;
use Solu1Guard25\Notification\NotificationService;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class NotificationController
{
    public function __construct(
        private readonly Connection $connection,
        private readonly NotificationService $notifications,
        private readonly NotificationDispatcher $dispatcher,
        private readonly ActorResolver $actors,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/notifications', name: 'api.action.s25_guard25.notifications', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function notificationHistory(Request $request): JsonResponse
    {
        $params = [];
        $where = '';
        $status = $request->query->get('status');
        if (in_array($status, ['pending', 'sending', 'sent', 'failed', 'suppressed', 'fallback'], true)) {
            $where = ' WHERE status = :status';
            $params['status'] = $status;
        }
        $limit = max(1, min(200, $request->query->getInt('limit', 50)));

        return $this->json([
            'data' => $this->rows(
                'SELECT id, audit_id, type, severity, recipient, channel, subject, status, attempts, last_attempt_at, last_error, created_at FROM s25_guard25_notification' . $where . ' ORDER BY id DESC LIMIT ' . $limit,
                $params
            ),
            'delivery' => [
                'channel' => $this->notifications->cloudDelivery() ? NotificationService::CHANNEL_CLOUD : NotificationService::CHANNEL_MAIL,
                'mailDisabled' => $this->dispatcher->mailDeliveryDisabled(),
            ],
        ]);
    }

    #[Route(path: '/api/_action/s25-guard25/notifications/test', name: 'api.action.s25_guard25.notifications_test', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function sendTest(): JsonResponse
    {
        $actor = $this->actors->resolve();
        $queued = $this->notifications->notify(new Alert('test', 'low', 'Test Notification', 'Test Notification',
            ['Requested By' => $actor['actor'], 'Timestamp' => gmdate('Y-m-d H:i') . ' UTC'],
            'This is a test message from the guard25. No action is required.', 'test:' . bin2hex(random_bytes(8))), true);
        $result = $this->dispatcher->deliverDue(50, onlyType: 'test');

        return $this->json(['queued' => $queued, 'delivery' => $result]);
    }

    #[Route(path: '/api/_action/s25-guard25/notifications/{id}/retry', name: 'api.action.s25_guard25.notifications_retry', methods: ['POST'], requirements: ['id' => '\d+'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function retry(int $id): JsonResponse
    {
        $updated = $this->connection->executeStatement(
            "UPDATE s25_guard25_notification SET status = 'pending', attempts = 0, next_attempt_at = UTC_TIMESTAMP(3), last_error = NULL WHERE id = :id AND status IN ('failed', 'suppressed')",
            ['id' => $id]
        );
        if ($updated !== 1) {
            throw new NotFoundHttpException('No failed notification with this id');
        }

        return $this->json(['delivery' => $this->dispatcher->deliverDue(1, onlyId: $id)]);
    }

    /** @return list<array<string, mixed>> */
    private function rows(string $sql, array $params = []): array
    {
        return $this->connection->fetchAllAssociative($sql, $params);
    }

    private function json(array $data): JsonResponse
    {
        return new JsonResponse($data, 200, ['Cache-Control' => 'no-store']);
    }
}
