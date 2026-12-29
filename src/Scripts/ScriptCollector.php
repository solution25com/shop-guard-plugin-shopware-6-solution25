<?php declare(strict_types=1);

namespace Solu1Guard25\Scripts;

use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\Event\TerminateEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Contracts\Service\ResetInterface;

final class ScriptCollector implements EventSubscriberInterface, ResetInterface
{
    private const ORIGINAL_URI = 'sw-original-request-uri';
    private const MAX_HTML = 4194304;

    /** @var array{page: string, url: string, html: string}|null */
    private ?array $pending = null;

    public function __construct(
        private readonly ScriptInventory $inventory,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::RESPONSE => ['onResponse', -2048],
            KernelEvents::TERMINATE => ['onTerminate', -220],
        ];
    }

    public function onResponse(ResponseEvent $event): void
    {
        try {
            $request = $event->getRequest();
            $page = ScriptInventory::PAGES[(string) $request->attributes->get('_route')] ?? null;
            $response = $event->getResponse();
            if ($page === null || !$event->isMainRequest() || $request->getMethod() !== Request::METHOD_GET || $response->getStatusCode() !== 200
                || !str_contains(strtolower((string) $response->headers->get('Content-Type', '')), 'text/html')
                || !$this->entitlements->allows(Feature::SCRIPT_MONITORING)) {
                return;
            }
            $html = $response->getContent();
            if (!\is_string($html) || $html === '' || \strlen($html) > self::MAX_HTML) {
                return;
            }
            $this->pending = ['page' => $page, 'url' => self::pageUrl($request), 'html' => $html];
        } catch (\Throwable) {
            $this->pending = null;
        }
    }

    public function onTerminate(TerminateEvent $event): void
    {
        $pending = $this->pending;
        $this->pending = null;
        if ($pending === null || !$event->isMainRequest()) {
            return;
        }
        try {
            if (!$this->inventory->observeDue($pending['page'])) {
                return;
            }
            $inventory = ScriptExtractor::extract($pending['html'], $pending['url']);
            if ($inventory === null || !$this->inventory->record($pending['page'], $pending['url'], $inventory)) {
                return;
            }
            if ($this->inventory->reportDue()) {
                $this->inventory->report();
            }
        } catch (\Throwable) {
        }
    }

    public function reset(): void
    {
        $this->pending = null;
    }

    private static function pageUrl(Request $request): string
    {
        $original = $request->attributes->get(self::ORIGINAL_URI);
        $uri = \is_string($original) && str_starts_with($original, '/') ? $original : $request->getRequestUri();
        $path = strtok($uri, '?#');

        return $request->getSchemeAndHttpHost() . (\is_string($path) && $path !== '' ? $path : '/');
    }
}
