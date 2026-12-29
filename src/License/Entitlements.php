<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Symfony\Contracts\Service\ResetInterface;

final class Entitlements implements ResetInterface
{
    private const MEMO_SECONDS = 30;
    private const USABLE = ['active', 'grace'];

    /** @var array{st: string, pln: string, feat: list<string>, exp: int}|null */
    private ?array $payload = null;
    private int $loadedAt = 0;

    public function __construct(
        private readonly LicenseStore $store,
        private readonly LicenseSettings $settings,
        private readonly InstallationId $installation,
    ) {
    }

    public function active(): bool
    {
        return $this->payload() !== null;
    }

    public function allows(string $feature): bool
    {
        $payload = $this->payload();

        return $payload !== null && \in_array($feature, $payload['feat'], true);
    }

    /** @return list<string> */
    public function features(): array
    {
        return $this->payload()['feat'] ?? [];
    }

    public function plan(): ?string
    {
        return $this->payload()['pln'] ?? null;
    }

    public function reset(): void
    {
        $this->payload = null;
        $this->loadedAt = 0;
    }

    /** @return array{st: string, pln: string, feat: list<string>, exp: int}|null */
    private function payload(): ?array
    {
        $now = time();
        if ($this->loadedAt === 0 || $now - $this->loadedAt >= self::MEMO_SECONDS) {
            $this->payload = $this->verify($now);
            $this->loadedAt = $now;
        }
        if ($this->payload !== null && $this->payload['exp'] <= $now) {
            $this->payload = null;
        }

        return $this->payload;
    }

    /** @return array{st: string, pln: string, feat: list<string>, exp: int}|null */
    private function verify(int $now): ?array
    {
        try {
            $row = $this->store->load();
        } catch (\Throwable) {
            return null;
        }
        $token = $row['token'] ?? null;
        if ($row === null || !\is_string($token) || $token === '' || !\in_array((string) $row['status'], self::USABLE, true)) {
            return null;
        }
        $instanceId = $this->installation->get();
        if ($instanceId === null || !hash_equals($instanceId, (string) $row['instance_id'])) {
            return null;
        }
        $payload = AccessToken::verify($token, $this->settings->publicKey(), $instanceId, $now);
        if ($payload === null) {
            return null;
        }

        return ['st' => $payload['st'], 'pln' => $payload['pln'], 'feat' => $payload['feat'], 'exp' => $payload['exp']];
    }
}
