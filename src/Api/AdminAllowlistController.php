<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Shopware\Core\PlatformRequest;
use Solu1Guard25\Network\AdminAllowlist;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class AdminAllowlistController
{
    public function __construct(private readonly AdminAllowlist $allowlist)
    {
    }

    #[Route(path: '/api/_action/s25-guard25/admin-allowlist', name: 'api.action.s25_guard25.admin_allowlist', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function status(Request $request): JsonResponse
    {
        $ip = $request->getClientIp();

        return new JsonResponse([
            'configured' => $this->allowlist->configured(),
            'enforced' => $this->allowlist->enforced(),
            'environmentOff' => AdminAllowlist::disabledByEnvironment(),
            'networks' => count($this->allowlist->entries()),
            'clientIp' => $ip,
            'clientAllowed' => $this->allowlist->allows($ip),
        ], 200, ['Cache-Control' => 'no-store']);
    }
}
