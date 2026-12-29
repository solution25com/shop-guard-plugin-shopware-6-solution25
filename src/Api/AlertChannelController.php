<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Psr\Log\LoggerInterface;
use Shopware\Core\PlatformRequest;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Cloud\CloudStatus;
use Solu1Guard25\License\LicenseService;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Notification\AlertChannels;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class AlertChannelController
{
    public function __construct(
        private readonly AlertChannels $channels,
        private readonly CloudClient $cloud,
        private readonly CloudStatus $status,
        private readonly LicenseService $license,
        private readonly ActorResolver $actors,
        private readonly LoggerInterface $securityLogger,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/alert-channels', name: 'api.action.s25_guard25.alert_channels', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function list(): JsonResponse
    {
        $services = $this->status->get()['services'] ?? [];

        return $this->json([
            'channels' => $this->channels->summary(),
            'delivery' => \is_array($services['alertChannels'] ?? null) ? $services['alertChannels'] : null,
        ]);
    }

    #[Route(path: '/api/_action/s25-guard25/alert-channels/test', name: 'api.action.s25_guard25.alert_channels_test', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function test(): JsonResponse
    {
        $channels = $this->channels->summary();
        if ($channels === []) {
            return $this->json(['error' => 'no_channels'], 400);
        }
        $this->license->checkIn();
        $this->status->forget();
        $response = $this->cloud->call('/v1/alert-channels/test', [], 10, 15, false);
        $actor = $this->actors->resolve();
        $this->securityLogger->info('guard25 alert channel test requested', [
            'event' => 'notification.channel_test',
            'target' => mb_substr(implode(', ', array_map(static fn (array $channel): string => $channel['type'] . ' (' . $channel['host'] . ')', $channels)), 0, 255),
            'result' => $response['outcome'],
            'actor' => $actor['actor'] ?? null,
            'actor_id' => $actor['actor_id'] ?? null,
            'source' => $actor['source'] ?? null,
            'severity' => 'info',
        ]);

        return match ($response['outcome']) {
            CloudClient::OK => $this->json(['queued' => \is_int($response['body']['queued'] ?? null) ? max(0, $response['body']['queued']) : 0]),
            CloudClient::NOT_IN_PLAN => $this->json(['error' => 'feature_not_in_plan'], 403),
            CloudClient::RATE_LIMITED => $this->json(['error' => 'rate_limited'], 429),
            default => $this->json(['error' => 'unavailable'], 503),
        };
    }

    /** @param array<string, mixed> $data */
    private function json(array $data, int $status = 200): JsonResponse
    {
        return new JsonResponse($data, $status, ['Cache-Control' => 'no-store']);
    }
}
