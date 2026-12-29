<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTaskHandler;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * Starts the scheduled full (daily) and quick (hourly) scans when automatic scans are switched on; skipped while
 * another scan is running. Off by default: scans run when started in the Security Center or with the CLI.
 */
final class SecurityScanTaskHandler extends ScheduledTaskHandler
{
    private string $mode = ScanService::MODE_FULL;

    public function __construct(
        EntityRepository $scheduledTaskRepository,
        LoggerInterface $exceptionLogger,
        private readonly ScanService $scanService,
        private readonly ScanSettings $settings,
        private readonly Entitlements $entitlements,
    ) {
        parent::__construct($scheduledTaskRepository, $exceptionLogger);
    }

    public function __invoke($task): void
    {
        $this->mode = $task instanceof QuickScanTask ? ScanService::MODE_QUICK : ScanService::MODE_FULL;
        parent::__invoke($task);
    }

    public function run(): void
    {
        if (!$this->entitlements->allows(Feature::MALWARE_SCAN)) {
            return;
        }
        if (!$this->settings->isAutomaticScanEnabled()) {
            return;
        }

        $result = $this->scanService->start($this->mode, 'scheduled');
        if ($result['firstStep'] !== null) {
            $this->scanService->dispatch($result['firstStep']);
        }
    }
}
