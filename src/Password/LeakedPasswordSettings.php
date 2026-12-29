<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Shopware\Core\System\SystemConfig\SystemConfigService;

/** Settings of the leaked-password protection. Defaults apply while a key is not stored yet. */
final class LeakedPasswordSettings
{
    private const PREFIX = 'Solu1Guard25.config.';

    public function __construct(private readonly SystemConfigService $config)
    {
    }

    public function enabled(): bool
    {
        return $this->config->get(self::PREFIX . 'leakedPasswordCheck') !== false;
    }

    /** Days after which Administration users must log in with their password again (0 = off). */
    public function recheckDays(): int
    {
        $value = $this->config->get(self::PREFIX . 'adminPasswordRecheckDays');

        return \is_int($value) ? max(0, min(365, $value)) : 30;
    }
}
