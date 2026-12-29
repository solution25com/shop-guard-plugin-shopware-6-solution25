<?php declare(strict_types=1);

namespace Solu1Guard25\Audit;

use Doctrine\DBAL\Connection;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Solu1Guard25\Cloud\OffsiteLogForwarder;
use Solu1Guard25\Cloud\OffsiteLogPolicy;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class SecurityLogger extends AbstractLogger
{
    /** @var array<string, int> */
    private const FIELDS = [
        'user_id' => 64, 'actor_id' => 64, 'actor' => 255, 'client_ip' => 64, 'method' => 64, 'result' => 200,
        'setting' => 200, 'source' => 32, 'severity' => 16, 'target' => 255, 'role' => 255, 'count' => 32,
        'extension' => 255, 'extension_type' => 16, 'version' => 64, 'previous_version' => 64, 'observation' => 16,
        'old_value' => 500, 'new_value' => 500, 'changes' => 2000, 'path' => 500,
    ];

    public function __construct(
        private readonly Connection $connection,
        private readonly LoggerInterface $fallback,
        private readonly ?EventDispatcherInterface $dispatcher = null,
        private readonly ?Entitlements $entitlements = null,
        private readonly ?OffsiteLogPolicy $offsite = null,
    ) {
    }

    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $event = $context['event'] ?? null;
        if (!is_string($event) || !preg_match('/^[a-z0-9_.]{1,100}$/D', $event)) {
            return;
        }
        if ($this->entitlements !== null && !str_starts_with($event, 'license.') && $event !== 'plugin.lifecycle_blocked'
            && !$this->entitlements->allows(Feature::ACTIVITY_LOG)) {
            return;
        }
        $safe = [];
        foreach (self::FIELDS as $field => $max) {
            if (isset($context[$field]) && is_scalar($context[$field])) {
                $safe[$field] = mb_substr((string) $context[$field], 0, $max);
            }
        }
        try {
            $this->fallback->log($level, 'Solu1Guard25: ' . $event, ['event' => $event] + $safe);
        } catch (\Throwable) {
        }

        $auditId = null;
        try {
            $auditId = $this->persist([
                'event' => $event,
                'occurred_at' => (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.v'),
                'context' => json_encode($safe, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE),
            ]);
        } catch (\Throwable) {
            try {
                $this->fallback->error('Security audit persistence failed', ['event' => $event]);
            } catch (\Throwable) {
            }
        }

        if ($this->dispatcher !== null) {
            try {
                $transient = [];
                foreach ($context as $key => $value) {
                    if (is_string($key) && str_starts_with($key, '_')) {
                        $transient[substr($key, 1)] = $value;
                    }
                }
                $this->dispatcher->dispatch(new SecurityEventRecorded($event, (string) $level, $safe, $auditId, $transient));
            } catch (\Throwable $e) {
                try {
                    $this->fallback->error('Security alert processing failed', ['event' => $event, 'error' => $e::class]);
                } catch (\Throwable) {
                }
            }
        }
    }

    /** @param array<string, string> $row */
    private function persist(array $row): int
    {
        if ($this->offsite !== null && $this->offsite->eligible()) {
            try {
                $this->connection->insert('s25_guard25_audit', $row + ['offsite_state' => OffsiteLogForwarder::PENDING]);

                return (int) $this->connection->lastInsertId();
            } catch (\Throwable) {
            }
        }
        $this->connection->insert('s25_guard25_audit', $row);

        return (int) $this->connection->lastInsertId();
    }
}
