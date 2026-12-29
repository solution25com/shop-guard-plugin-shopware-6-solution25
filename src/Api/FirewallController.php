<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Solu1Guard25\Authentication\LoginAttemptStore;
use Solu1Guard25\Firewall\IpBanService;
use Solu1Guard25\Monitoring\ActorResolver;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class FirewallController
{
    public function __construct(
        private readonly IpBanService $bans,
        private readonly ActorResolver $actors,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/firewall', name: 'api.action.s25_guard25.firewall', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function list(Request $request): JsonResponse
    {
        return new JsonResponse([
            'bans' => $this->bans->listBans(),
            'failures' => $this->bans->listFailures(),
            'clientIp' => $request->getClientIp(),
        ]);
    }

    #[Route(path: '/api/_action/s25-guard25/firewall/ban', name: 'api.action.s25_guard25.firewall_ban', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function ban(Request $request, Context $context): JsonResponse
    {
        $ip = trim((string) $request->request->get('ip', ''));
        if (filter_var($ip, \FILTER_VALIDATE_IP) === false) {
            throw new BadRequestHttpException('Invalid IP address');
        }
        $own = $request->getClientIp();
        if ($own !== null && LoginAttemptStore::keyFor($own) === LoginAttemptStore::keyFor($ip)) {
            throw new BadRequestHttpException('You cannot ban your own IP address; you would lock yourself out of the Administration.');
        }
        $hours = $request->request->get('hours');
        if ($hours !== null && $hours !== '' && (!is_numeric($hours) || (int) $hours < 1 || (int) $hours > 87600)) {
            throw new BadRequestHttpException('The ban duration must be 1 to 87600 hours, or empty for a permanent ban.');
        }
        $note = $request->request->get('note');

        if (!$this->bans->ban($ip, $hours === null || $hours === '' ? null : (int) $hours, \is_string($note) && $note !== '' ? $note : null, $this->actors->resolve($context)['actor'])) {
            throw new BadRequestHttpException('This address is in a trusted network or private, so it cannot be banned.');
        }

        return new JsonResponse(['banned' => true]);
    }

    #[Route(path: '/api/_action/s25-guard25/firewall/unban', name: 'api.action.s25_guard25.firewall_unban', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function unban(Request $request, Context $context): JsonResponse
    {
        $input = $request->request->get('ip');
        $ip = \is_string($input) ? LoginAttemptStore::normalizeKey(trim($input)) : null;
        if ($ip === null) {
            throw new BadRequestHttpException('Invalid IP address');
        }

        return new JsonResponse(['removed' => $this->bans->unban($ip, $this->actors->resolve($context)['actor'])]);
    }
}
