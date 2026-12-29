<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Solu1Guard25\Cloud\CloudStatus;
use Solu1Guard25\License\LicenseReauthenticator;
use Solu1Guard25\License\LicenseService;
use Solu1Guard25\License\LicenseSettings;
use Solu1Guard25\License\PlanCatalog;
use Solu1Guard25\Monitoring\ActorResolver;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class LicenseController
{
    public function __construct(
        private readonly LicenseService $license,
        private readonly ActorResolver $actors,
        private readonly LicenseReauthenticator $reauthenticator,
        private readonly CloudStatus $services,
        private readonly LicenseSettings $settings,
        private readonly PlanCatalog $plans,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/license', name: 'api.action.s25_guard25.license', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function status(Context $context): JsonResponse
    {
        $userId = $this->userId($context);

        return $this->json($this->license->status() + [
            'codeRequired' => $userId !== null && $this->reauthenticator->needsCode($userId),
            'portalUrl' => $this->settings->portalUrl(),
        ]);
    }

    #[Route(path: '/api/_action/s25-guard25/license/activate', name: 'api.action.s25_guard25.license_activate', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function activate(Request $request, Context $context): JsonResponse
    {
        $this->requireAdmin($context);
        if ($this->license->requiresReauthentication() && !$this->reauthenticated($request, $context)) {
            return $this->json(['ok' => false, 'error' => 'reauthentication_required', 'status' => $this->license->status()], 403);
        }
        $key = $request->request->get('licenseKey');
        $consent = $request->request->has('shareUsageData') ? $request->request->getBoolean('shareUsageData') : null;
        $result = $this->license->activate(\is_string($key) ? $key : '', $this->actor(), $consent);

        return $this->json($result, $result['ok'] ? 200 : 400);
    }

    #[Route(path: '/api/_action/s25-guard25/license/deactivate', name: 'api.action.s25_guard25.license_deactivate', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function deactivate(Request $request, Context $context): JsonResponse
    {
        $this->requireAdmin($context);
        if (!$this->reauthenticated($request, $context)) {
            return $this->json(['ok' => false, 'error' => 'reauthentication_required', 'status' => $this->license->status()], 403);
        }
        $actor = $this->actors->resolve();
        $result = $this->license->deactivate($actor['actor'] ?? 'Administration', $actor['source'] ?? 'Administration');

        return $this->json($result, $result['ok'] ? 200 : 400);
    }

    #[Route(path: '/api/_action/s25-guard25/license/refresh', name: 'api.action.s25_guard25.license_refresh', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function refresh(Request $request): JsonResponse
    {
        $this->license->checkIn($request->request->getBoolean('reconnect'));
        $this->services->forget();

        return $this->json($this->license->status());
    }

    #[Route(path: '/api/_action/s25-guard25/license/services', name: 'api.action.s25_guard25.license_services', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function services(): JsonResponse
    {
        return $this->json($this->services->get());
    }

    #[Route(path: '/api/_action/s25-guard25/license/plans', name: 'api.action.s25_guard25.license_plans', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function plans(): JsonResponse
    {
        return $this->json($this->plans->get());
    }

    #[Route(path: '/api/_action/s25-guard25/license/consent', name: 'api.action.s25_guard25.license_consent', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function consent(Request $request, Context $context): JsonResponse
    {
        $this->requireAdmin($context);
        $this->license->setTelemetryConsent($request->request->getBoolean('shareUsageData'), $this->actor());

        return $this->json($this->license->status());
    }

    private function reauthenticated(Request $request, Context $context): bool
    {
        $userId = $this->userId($context);

        return $userId !== null && $this->reauthenticator->verify($userId, $request->request->get('password'), $request->request->get('code'));
    }

    private function requireAdmin(Context $context): void
    {
        $source = $context->getSource();
        if (!$source instanceof AdminApiSource || !$source->isAdmin()) {
            throw new AccessDeniedHttpException('Only administrators may change the guard25 license.');
        }
    }

    private function userId(Context $context): ?string
    {
        $source = $context->getSource();

        return $source instanceof AdminApiSource && $source->getIntegrationId() === null ? $source->getUserId() : null;
    }

    private function actor(): string
    {
        return $this->actors->resolve()['actor'] ?? 'Administration';
    }

    /** @param array<string, mixed> $data */
    private function json(array $data, int $status = 200): JsonResponse
    {
        return new JsonResponse($data, $status, ['Cache-Control' => 'no-store']);
    }
}
