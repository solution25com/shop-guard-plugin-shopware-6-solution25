<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;


final class ScanStepHandler
{
    public function __construct(private readonly ScanService $scanService)
    {
    }

    public function __invoke(ScanStep $step): void
    {
        $next = $this->scanService->execute($step);
        if ($next !== null) {
            $this->scanService->dispatch($next);
        }
    }
}
