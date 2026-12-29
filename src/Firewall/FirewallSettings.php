<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Solu1Guard25\Network\TrustedNetworkMatcher;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * Settings of the storefront login protection and the site-wide firewall. Defaults apply while a key is not
 * stored yet (e.g. right after an update), so the protection never silently turns off.
 */
final class FirewallSettings
{
    private const PREFIX = 'Solu1Guard25.config.';

    /** Loopback and link-local; private ranges are checked with FILTER_FLAG_NO_PRIV_RANGE. */
    private const LOCAL_NETWORKS = "127.0.0.0/8\n::1/128\n169.254.0.0/16\nfe80::/10";

    public function __construct(
        private readonly SystemConfigService $config,
        private readonly TrustedNetworkMatcher $networks,
    ) {
    }

    public function storefrontProtectionEnabled(): bool
    {
        return $this->bool('storefrontLoginProtection', true);
    }

    public function storefrontThreshold(): int
    {
        return $this->int('storefrontLoginThreshold', 5, 1, 100);
    }

    public function storefrontWindowMinutes(): int
    {
        return $this->int('storefrontLoginWindowMinutes', 15, 1, 1440);
    }

    public function probeBlockingEnabled(): bool
    {
        return $this->bool('probeBlocking', true);
    }

    public function firstBanHours(): int
    {
        return $this->int('banFirstHours', 1, 1, 720);
    }

    public function repeatBanHours(): int
    {
        return $this->int('banRepeatHours', 24, 1, 8760);
    }

    /** Lockout number from which a ban is permanent; 0 = never. */
    public function permanentAfter(): int
    {
        return $this->int('banPermanentAfter', 3, 0, 100);
    }

    public function escalationDays(): int
    {
        return $this->int('banEscalationDays', 30, 1, 365);
    }

    /**
     * Trusted networks (shared with the Administration lockout) and, unless switched off, private and local
     * addresses are never banned: behind an unconfigured proxy every visitor shares one private address.
     */
    public function isExempt(string $ip): bool
    {
        if ($this->networks->matches($ip, $this->networks->parseEntries($this->config->getString(self::PREFIX . 'trustedNetworks')))) {
            return true;
        }

        if (!$this->bool('neverBanPrivateIps', true)) {
            return false;
        }

        return filter_var($ip, \FILTER_VALIDATE_IP, \FILTER_FLAG_NO_PRIV_RANGE) === false
            || $this->networks->matches($ip, $this->networks->parseEntries(self::LOCAL_NETWORKS));
    }

    private function bool(string $key, bool $default): bool
    {
        $value = $this->config->get(self::PREFIX . $key);

        return \is_bool($value) ? $value : $default;
    }

    private function int(string $key, int $default, int $min, int $max): int
    {
        $value = $this->config->get(self::PREFIX . $key);

        return \is_int($value) ? max($min, min($max, $value)) : $default;
    }
}
