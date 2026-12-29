<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Scripts\ScriptInventory;
use Solu1Guard25\Scripts\ScriptMonitor;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class ScriptController
{
    public function __construct(
        private readonly ScriptMonitor $monitor,
        private readonly ScriptInventory $inventory,
        private readonly ActorResolver $actors,
        private readonly LoggerInterface $securityLogger,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/scripts', name: 'api.action.s25_guard25.scripts', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function list(): JsonResponse
    {
        $result = $this->monitor->list();

        return $this->json(['outcome' => $result['outcome'], 'inventory' => $result['data'], 'local' => $this->inventory->summary()]);
    }

    #[Route(path: '/api/_action/s25-guard25/scripts/approve', name: 'api.action.s25_guard25.scripts_approve', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function approve(Request $request, Context $context): JsonResponse
    {
        $source = $context->getSource();
        if (!$source instanceof AdminApiSource || !$source->isAdmin()) {
            return $this->json(['error' => 'insufficient_privileges'], 403);
        }
        $items = ScriptMonitor::items($request->request->all()['items'] ?? null);
        $approved = $request->request->all()['approved'] ?? null;
        $reason = ScriptMonitor::reason($request->request->all()['reason'] ?? null);
        if ($items === null || !\is_bool($approved) || ($approved && $reason === null)) {
            return $this->json(['error' => 'invalid_request'], 400);
        }
        $outcome = $this->monitor->approve($items, $approved, $approved ? $reason : null);
        if ($outcome !== CloudClient::OK) {
            return match ($outcome) {
                CloudClient::NOT_IN_PLAN => $this->json(['error' => 'feature_not_in_plan'], 403),
                CloudClient::RATE_LIMITED => $this->json(['error' => 'rate_limited'], 429),
                default => $this->json(['error' => 'unavailable'], 503),
            };
        }
        $actor = $this->actors->resolve();
        $this->securityLogger->warning('guard25 storefront script approval changed', [
            'event' => 'scripts.approval_changed',
            'result' => $approved ? 'approved' : 'approval removed',
            'changes' => mb_substr(implode(' | ', array_map(static fn (array $item): string => array_key_first($item) . ': ' . reset($item), $items)), 0, 2000),
            'new_value' => $reason,
            'count' => \count($items),
            'actor' => $actor['actor'] ?? null,
            'actor_id' => $actor['actor_id'] ?? null,
            'source' => $actor['source'] ?? null,
            'client_ip' => $request->getClientIp(),
            'severity' => $approved ? 'high' : 'medium',
        ]);

        return $this->json(['ok' => true]);
    }

    /** @param array<string, mixed> $data */
    private function json(array $data, int $status = 200): JsonResponse
    {
        return new JsonResponse($data, $status, ['Cache-Control' => 'no-store']);
    }
}
