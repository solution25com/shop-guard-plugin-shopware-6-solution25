<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Shopware\Core\DevOps\Environment\EnvironmentHelper;
use Shopware\Core\Framework\App\ShopId\ShopIdProvider;
use Shopware\Core\System\SystemConfig\SystemConfigService;

final class InstallationId
{
    public function __construct(
        private readonly ShopIdProvider $shopIds,
        private readonly ?SystemConfigService $config = null,
    ) {
    }

    public function get(): ?string
    {
        $shopId = $this->shopId();
        $host = self::host();
        if ($shopId === null || $host === null) {
            return null;
        }

        return $shopId . '-' . substr(hash('sha256', $host), 0, 12);
    }

    public static function isShopIdentityKey(string $key): bool
    {
        return \in_array(strtolower(trim($key)), [
            strtolower(ShopIdProvider::SHOP_ID_SYSTEM_CONFIG_KEY),
            strtolower(ShopIdProvider::SHOP_ID_SYSTEM_CONFIG_KEY_V2),
        ], true);
    }

    public static function host(): ?string
    {
        $host = parse_url((string) EnvironmentHelper::getVariable('APP_URL', ''), \PHP_URL_HOST);
        if (!\is_string($host) || $host === '') {
            return null;
        }

        return strtolower(rtrim($host, '.'));
    }

    private function shopId(): ?string
    {
        try {
            $id = $this->shopIds->getShopId()->id;
        } catch (\Throwable) {
            $stored = $this->config?->get(ShopIdProvider::SHOP_ID_SYSTEM_CONFIG_KEY_V2) ?? $this->config?->get(ShopIdProvider::SHOP_ID_SYSTEM_CONFIG_KEY);
            $id = \is_array($stored) ? (string) ($stored['id'] ?? $stored['value'] ?? '') : '';
        }

        return preg_match('/^[A-Za-z0-9_]{1,40}$/', $id) === 1 ? $id : null;
    }
}
