<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class OffsiteLogPolicy
{
    public const SETTING = 'Solu1Guard25.config.offsiteLogEnabled';

    public function __construct(
        private readonly Entitlements $entitlements,
        private readonly ?SystemConfigService $config = null,
    ) {
    }

    public function enabled(): bool
    {
        if ($this->config === null) {
            return true;
        }
        try {
            $value = $this->config->get(self::SETTING);
        } catch (\Throwable) {
            return true;
        }

        return $value === null || (bool) $value;
    }

    public function eligible(): bool
    {
        try {
            return $this->entitlements->allows(Feature::OFFSITE_LOG) && $this->enabled();
        } catch (\Throwable) {
            return false;
        }
    }
}
