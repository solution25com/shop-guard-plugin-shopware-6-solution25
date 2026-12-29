<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Psr\Log\LoggerInterface;
use Solu1Guard25\Cloud\DetectionRules;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final class VirtualPatchSubscriber implements EventSubscriberInterface
{
    public const CODE = 'GUARD25_REQUEST_BLOCKED';
    private const BODY_BYTES = 65536;
    private const LOG_SECONDS = 600;
    private const ERROR_LOG_SECONDS = 86400;

    public function __construct(
        private readonly DetectionRules $rules,
        private readonly Entitlements $entitlements,
        private readonly LoggerInterface $securityLogger,
        private readonly CacheInterface $cache,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => ['onRequest', 41]];
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || !$this->entitlements->allows(Feature::VIRTUAL_PATCHING)) {
            return;
        }
        $patches = $this->rules->virtualPatches();
        if ($patches === []) {
            return;
        }
        $request = $event->getRequest();
        $method = strtoupper($request->getMethod());
        $path = rawurldecode($request->getPathInfo());
        foreach ($patches as $patch) {
            if ($this->matches($patch, $request, $method, $path)) {
                $this->record($patch, $request, $method, $path);
                $event->setResponse(self::blockedResponse($request));

                return;
            }
        }
    }

    public static function blockedResponse(Request $request): Response
    {
        $path = $request->getPathInfo();
        $accept = strtolower((string) $request->headers->get('Accept', ''));
        $type = strtolower((string) $request->headers->get('Content-Type', ''));
        if (str_starts_with($path, '/api/') || str_starts_with($path, '/store-api/') || str_contains($accept, 'json') || str_contains($type, 'json')) {
            $response = new JsonResponse(['errors' => [['status' => '403', 'code' => self::CODE]]], Response::HTTP_FORBIDDEN);
        } else {
            $response = new Response('Forbidden', Response::HTTP_FORBIDDEN, ['Content-Type' => 'text/plain; charset=utf-8']);
        }
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }

    /** @param array<string, mixed> $patch */
    private function matches(array $patch, Request $request, string $method, string $path): bool
    {
        if ($patch['methods'] !== [] && !\in_array($method, $patch['methods'], true)) {
            return false;
        }
        if (!$this->test($patch, $patch['path'], [$path])) {
            return false;
        }
        if ($patch['query'] !== null) {
            $query = (string) $request->server->get('QUERY_STRING', '');
            if (!$this->test($patch, $patch['query'], [$query, urldecode($query)])) {
                return false;
            }
        }
        foreach ($patch['headers'] as $name => $pattern) {
            $values = $request->headers->all($name);
            if (!$this->test($patch, $pattern, [implode(', ', array_map('strval', $values))])) {
                return false;
            }
        }
        if ($patch['body'] !== null) {
            $body = substr((string) $request->getContent(), 0, self::BODY_BYTES);
            if (!$this->test($patch, $patch['body'], [$body, urldecode($body)])) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $patch
     * @param list<string> $subjects
     */
    private function test(array $patch, string $pattern, array $subjects): bool
    {
        foreach (array_unique($subjects) as $subject) {
            $result = @preg_match($pattern, $subject);
            if ($result === 1) {
                return true;
            }
            if ($result === false) {
                $this->recordError($patch);

                return false;
            }
        }

        return false;
    }

    /** @param array<string, mixed> $patch */
    private function record(array $patch, Request $request, string $method, string $path): void
    {
        $ip = (string) $request->getClientIp();
        if (!$this->first('s25_guard25_vpatch_' . hash('sha256', $patch['id'] . '|' . $ip), self::LOG_SECONDS)) {
            return;
        }
        try {
            $this->securityLogger->warning('guard25 virtual patch blocked a request', [
                'event' => 'firewall.virtual_patch_blocked',
                'target' => $patch['id'],
                'result' => $patch['cve'] ?? mb_substr((string) $patch['title'], 0, 200),
                'method' => $method,
                'path' => mb_substr($path, 0, 500),
                'client_ip' => $ip,
                'severity' => $patch['severity'],
            ]);
        } catch (\Throwable) {
        }
    }

    /** @param array<string, mixed> $patch */
    private function recordError(array $patch): void
    {
        if (!$this->first('s25_guard25_vpatch_error_' . hash('sha256', $patch['id'] . '|' . ($this->rules->version() ?? '')), self::ERROR_LOG_SECONDS)) {
            return;
        }
        try {
            $this->securityLogger->warning('guard25 virtual patch pattern failed', [
                'event' => 'firewall.virtual_patch_error',
                'target' => $patch['id'],
                'result' => mb_substr((string) preg_last_error_msg(), 0, 200),
                'version' => $this->rules->version(),
                'severity' => 'medium',
            ]);
        } catch (\Throwable) {
        }
    }

    private function first(string $key, int $seconds): bool
    {
        $fresh = false;
        try {
            $this->cache->get($key, static function (ItemInterface $item) use ($seconds, &$fresh): int {
                $item->expiresAfter($seconds);
                $fresh = true;

                return 1;
            });
        } catch (\Throwable) {
            return true;
        }

        return $fresh;
    }
}
