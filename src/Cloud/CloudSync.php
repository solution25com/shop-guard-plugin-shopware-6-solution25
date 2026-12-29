<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Monitoring\SecurityState;
use Solu1Guard25\Scripts\ScriptInventory;

final class CloudSync
{
    public const STATE_KEY = 'cloud_sync';
    private const LOCK = 's25_guard25_cloud_sync';

    public function __construct(
        private readonly Entitlements $entitlements,
        private readonly DetectionRules $rules,
        private readonly OffsiteLogForwarder $forwarder,
        private readonly IpReputationSync $reputation,
        private readonly ReportSnapshot $reports,
        private readonly SecurityState $state,
        private readonly Connection $connection,
        private readonly LoggerInterface $logger,
        private readonly ?ScriptInventory $scripts = null,
    ) {
    }

    public function due(int $seconds): bool
    {
        try {
            $state = $this->state->get(self::STATE_KEY);
        } catch (\Throwable) {
            return false;
        }

        return time() - (int) (\is_array($state) ? ($state['ranAt'] ?? 0) : 0) >= $seconds;
    }

    public function run(): void
    {
        if (!$this->entitlements->active() || !$this->acquire()) {
            return;
        }
        try {
            $this->state->set(self::STATE_KEY, ['ranAt' => time()]);
            $this->step('rules', function (): void {
                $patches = $this->entitlements->allows(Feature::VIRTUAL_PATCHING);
                if (($patches || $this->entitlements->allows(Feature::FIREWALL))
                    && $this->rules->refreshDue($patches ? DetectionRules::VIRTUAL_PATCH_REFRESH_SECONDS : DetectionRules::REFRESH_SECONDS)) {
                    $this->rules->refresh();
                }
            });
            $this->step('scripts', function (): void {
                if ($this->scripts !== null && $this->entitlements->allows(Feature::SCRIPT_MONITORING) && $this->scripts->reportDue()) {
                    $this->scripts->report();
                }
            });
            $this->step('offsite_log', fn () => $this->forwarder->forward());
            $this->step('ip_reputation', function (): void {
                if ($this->reputation->due()) {
                    $this->reputation->sync();
                }
            });
            $this->step('reports', function (): void {
                if ($this->reports->due()) {
                    $this->reports->send();
                }
            });
        } finally {
            $this->release();
        }
    }

    public function forwardLog(): void
    {
        if (!$this->forwarder->due(60) || !$this->acquire()) {
            return;
        }
        try {
            $this->step('offsite_log', fn () => $this->forwarder->forward());
        } finally {
            $this->release();
        }
    }

    private function step(string $name, callable $work): void
    {
        try {
            $work();
        } catch (\Throwable $exception) {
            $this->logger->warning('guard25 service sync step failed.', ['step' => $name, 'exception' => $exception->getMessage()]);
        }
    }

    private function acquire(): bool
    {
        try {
            return (int) $this->connection->fetchOne('SELECT GET_LOCK(:name, 0)', ['name' => self::LOCK]) === 1;
        } catch (\Throwable) {
            return false;
        }
    }

    private function release(): void
    {
        try {
            $this->connection->fetchOne('SELECT RELEASE_LOCK(:name)', ['name' => self::LOCK]);
        } catch (\Throwable) {
        }
    }
}
