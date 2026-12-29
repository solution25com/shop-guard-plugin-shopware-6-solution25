<?php declare(strict_types=1);

namespace Solu1Guard25\Network;

use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class AdminAllowlist
{
    public const ENV = 'SOLUTION25_GUARD25_ADMIN_ALLOWLIST';
    public const ENABLED = 'Solu1Guard25.config.adminAllowlistEnabled';
    public const NETWORKS = 'Solu1Guard25.config.adminAllowlist';

    public function __construct(
        private readonly SystemConfigService $config,
        private readonly TrustedNetworkMatcher $networks,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function disabledByEnvironment(): bool
    {
        $value = $_SERVER[self::ENV] ?? $_ENV[self::ENV] ?? getenv(self::ENV);

        return is_string($value) && in_array(strtolower(trim($value)), ['off', '0', 'false', 'disabled'], true);
    }

    public function configured(): bool
    {
        return $this->config->getBool(self::ENABLED);
    }

    public function enforced(): bool
    {
        return $this->configured() && !self::disabledByEnvironment() && $this->entitlements->allows(Feature::IP_BLOCKING);
    }

    /** @return list<string> */
    public function entries(): array
    {
        return $this->networks->parseEntries($this->config->getString(self::NETWORKS));
    }

    public function allows(?string $ip): bool
    {
        return $this->networks->matches($ip, $this->entries());
    }

    /** @param list<string> $entries */
    public function contains(?string $ip, array $entries): bool
    {
        return $this->networks->matches($ip, $entries);
    }

    /** @return list<string> */
    public function parse(string $value): array
    {
        return $this->networks->parseEntries($value);
    }
}
