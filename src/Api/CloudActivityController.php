<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Shopware\Core\PlatformRequest;
use Solu1Guard25\Cloud\ActivityHistory;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class CloudActivityController
{
    public function __construct(private readonly ActivityHistory $history)
    {
    }

    #[Route(path: '/api/_action/s25-guard25/cloud-activity', name: 'api.action.s25_guard25.cloud_activity', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function list(Request $request): JsonResponse
    {
        $before = $request->query->getInt('before');
        $limit = max(1, min(ActivityHistory::MAX_LIMIT, $request->query->getInt('limit', 50)));

        return new JsonResponse($this->history->page($before > 0 ? $before : null, $limit), 200, ['Cache-Control' => 'no-store']);
    }
}
