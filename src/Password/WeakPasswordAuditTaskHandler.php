<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTaskHandler;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * Hourly weak password audit with a bounded time budget per run; unfinished accounts continue in the next run. Accounts
 * whose password did not change are not checked again.
 */
final class WeakPasswordAuditTaskHandler extends ScheduledTaskHandler
{
    private const BUDGET_SECONDS = 120.0;

    public function __construct(
        EntityRepository $scheduledTaskRepository,
        LoggerInterface $exceptionLogger,
        private readonly WeakPasswordAudit $audit,
        private readonly Entitlements $entitlements,
    ) {
        parent::__construct($scheduledTaskRepository, $exceptionLogger);
    }

    public function run(): void
    {
        if (!$this->entitlements->allows(Feature::SECURITY_SCAN)) {
            return;
        }
        if ($this->audit->enabled()) {
            $this->audit->run(self::BUDGET_SECONDS);
        }
    }
}
