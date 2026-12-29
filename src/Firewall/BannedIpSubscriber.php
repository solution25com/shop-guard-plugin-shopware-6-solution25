<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * Answers banned addresses with 403: storefront-login bans on the storefront and Store API account routes,
 * site-wide bans (attack probes, manual bans) on every route. The request that triggered a ban gets the
 * 403 too (LOCKED_OUT_ATTRIBUTE), instead of a "wrong password" page that invites the next try.
 */
final class BannedIpSubscriber implements EventSubscriberInterface
{
    public const LOCKED_OUT_ATTRIBUTE = '_s25_guard25_locked_out';

    private const LOGIN_ROUTE_PREFIXES = ['frontend.account.', 'store-api.account.'];

    private const MESSAGE = 'Access from your IP address has been blocked because of suspicious activity.';

    public function __construct(
        private readonly IpBanService $bans,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            // After routing (32), before the context and controller.
            KernelEvents::REQUEST => ['onRequest', 31],
            KernelEvents::RESPONSE => 'onResponse',
        ];
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::IP_BLOCKING)) {
            return;
        }
        $request = $event->getRequest();
        $ip = $request->getClientIp();
        if (!$event->isMainRequest() || $ip === null) {
            return;
        }

        $route = (string) $request->attributes->get('_route');
        $loginRoute = false;
        foreach (self::LOGIN_ROUTE_PREFIXES as $prefix) {
            $loginRoute = $loginRoute || str_starts_with($route, $prefix);
        }

        if ($this->bans->isBanned($ip, siteWideOnly: !$loginRoute)) {
            $event->setResponse(self::blockedResponse($request));
        }
    }

    public function onResponse(ResponseEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::IP_BLOCKING)) {
            return;
        }
        if ($event->isMainRequest() && $event->getRequest()->attributes->get(self::LOCKED_OUT_ATTRIBUTE) === true) {
            $event->setResponse(self::blockedResponse($event->getRequest()));
        }
    }

    public static function blockedResponse(Request $request): Response
    {
        $path = $request->getPathInfo();
        if (str_starts_with($path, '/api/') || str_starts_with($path, '/store-api/') || str_starts_with((string) $request->attributes->get('_route'), 'store-api.')) {
            $response = new JsonResponse(['errors' => [[
                'status' => '403', 'code' => 'SOLUTION25_GUARD25_IP_BLOCKED', 'title' => 'Forbidden', 'detail' => self::MESSAGE,
            ]]], Response::HTTP_FORBIDDEN);
        } else {
            $response = new Response(
                '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>' . self::MESSAGE . '</p></body></html>',
                Response::HTTP_FORBIDDEN,
                ['Content-Type' => 'text/html; charset=utf-8']
            );
        }
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
