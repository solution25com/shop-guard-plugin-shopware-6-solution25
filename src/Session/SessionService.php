<?php declare(strict_types=1);

namespace Solu1Guard25\Session;

use Psr\Log\LoggerInterface;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class SessionService
{
    public const SETTING = 'Solu1Guard25.config.endSessionsOnCredentialChange';

    public function __construct(
        private readonly SessionStore $store,
        private readonly LoggerInterface $securityLogger,
        private readonly SystemConfigService $config,
        private readonly Entitlements $entitlements,
    ) {
    }

    public function enabled(): bool
    {
        return $this->entitlements->allows(Feature::TWO_FACTOR);
    }

    /** @return list<array<string, mixed>> */
    public function list(string $userId, ?string $currentAccessToken): array
    {
        $current = $currentAccessToken === null ? null : $this->store->sessionOfToken($currentAccessToken);
        $currentId = $current !== null && $current['user_id'] === strtolower($userId) ? $current['id'] : null;

        return array_map(static fn (array $row): array => [
            'id' => $row['id'],
            'current' => $row['id'] === $currentId,
            'createdAt' => $row['created_at'],
            'lastUsedAt' => $row['last_used_at'],
            'expiresAt' => $row['expires_at'],
            'ip' => $row['last_ip'] ?? $row['first_ip'],
            'firstIp' => $row['first_ip'],
            'device' => DeviceInfo::describe($row['user_agent']),
            'userAgent' => $row['user_agent'],
        ], $this->store->active($userId, self::now()));
    }

    /** @param array{actor: string, actor_id: ?string, source: string} $actor */
    public function endOne(string $userId, string $sessionId, string $reason, array $actor, ?string $ip): bool
    {
        $ended = $this->store->end($userId, $sessionId, $reason, self::now());
        if ($ended) {
            $this->audit($userId, 1, $reason, 'manual', $actor, $ip);
        }

        return $ended;
    }

    /** @param array{actor: string, actor_id: ?string, source: string} $actor */
    public function endAll(string $userId, ?string $keepAccessToken, string $reason, array $actor, ?string $ip): int
    {
        $count = $this->store->endAll($userId, $keepAccessToken, $reason, self::now());
        $this->audit($userId, $count, $reason, 'manual', $actor, $ip);

        return $count;
    }

    /** @param array{actor: string, actor_id: ?string, source: string} $actor */
    public function endAfterCredentialChange(string $userId, string $reason, ?string $keepAccessToken, array $actor, ?string $ip = null): int
    {
        if (!$this->enabled() || $this->config->get(self::SETTING) === false) {
            return 0;
        }
        try {
            $count = $this->store->endAll($userId, $keepAccessToken, $reason, self::now());
        } catch (\Throwable) {
            return 0;
        }
        if ($count > 0) {
            $this->audit($userId, $count, $reason, 'automatic', $actor, $ip);
        }

        return $count;
    }

    /** @param array{actor: string, actor_id: ?string, source: string} $actor */
    private function audit(string $userId, int $count, string $reason, string $method, array $actor, ?string $ip): void
    {
        $self = $actor['actor_id'] !== null && strtolower((string) $actor['actor_id']) === strtolower($userId);
        $this->securityLogger->warning('Administration sessions ended', array_filter([
            'event' => 'session.ended',
            'user_id' => strtolower($userId),
            'count' => (string) $count,
            'result' => $reason,
            'method' => $method,
            'severity' => $method === 'automatic' || $self ? 'low' : 'medium',
            'actor' => $actor['actor'],
            'actor_id' => $actor['actor_id'],
            'source' => $actor['source'],
            'client_ip' => $ip,
        ], static fn ($v) => $v !== null && $v !== ''));
    }

    private static function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }
}
