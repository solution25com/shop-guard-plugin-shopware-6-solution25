<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Shopware\Core\System\SystemConfig\SystemConfigService;

final class ScanSettings
{
    private const PREFIX = 'Solu1Guard25.config.';

    public function __construct(private readonly SystemConfigService $config)
    {
    }

    public function isAutomaticScanEnabled(): bool
    {
        return $this->config->get(self::PREFIX . 'automaticScans') === true;
    }

    public function getCustomerPasswordCheckLimit(): int
    {
        $value = $this->config->get(self::PREFIX . 'customerPasswordCheckLimit');

        return \is_int($value) ? max(0, min(100000, $value)) : 500;
    }

    public function isPublicFilesCheckEnabled(): bool
    {
        return $this->config->get(self::PREFIX . 'publicFilesCheck') !== false;
    }

    public function isPackageAdvisoryCheckEnabled(): bool
    {
        return $this->config->get(self::PREFIX . 'advisoryCheckEnabled') !== false;
    }
}
