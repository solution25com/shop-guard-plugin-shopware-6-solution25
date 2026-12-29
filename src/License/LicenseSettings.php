<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Shopware\Core\DevOps\Environment\EnvironmentHelper;

final class LicenseSettings
{
    public const API_URL_ENV = 'SOLUTION25_GUARD25_API_URL';
    public const PUBLIC_KEY_ENV = 'SOLUTION25_GUARD25_API_PUBLIC_KEY';
    public const DEFAULT_API_URL = 'https://be25guard.solution25.com';
    public const DEFAULT_PUBLIC_KEY = 'atrqWkyJ3fJYpQ0b5bi/xuRWzyluoyoCCVps0aMjEpo=';
    public const PORTAL_URL_ENV = 'SOLUTION25_GUARD25_PORTAL_URL';
    public const DEFAULT_PORTAL_URL = 'https://my.solution25.com/account/create?plugin=guard25&platform=shopware';

    public function apiUrl(): string
    {
        return rtrim(trim($this->value(self::API_URL_ENV, self::DEFAULT_API_URL)), '/');
    }

    public function publicKey(): string
    {
        return trim($this->value(self::PUBLIC_KEY_ENV, self::DEFAULT_PUBLIC_KEY));
    }

    public function portalUrl(): string
    {
        $url = trim($this->value(self::PORTAL_URL_ENV, self::DEFAULT_PORTAL_URL));

        return preg_match('#^https?://[^\s"\'<>]+$#', $url) === 1 ? $url : self::DEFAULT_PORTAL_URL;
    }

    public function overridesAllowed(): bool
    {
        return EnvironmentHelper::getVariable('APP_ENV') === 'dev';
    }

    private function value(string $name, string $default): string
    {
        return $this->overridesAllowed() ? (string) EnvironmentHelper::getVariable($name, $default) : $default;
    }

    public function isConfigured(): bool
    {
        $key = base64_decode($this->publicKey(), true);

        return preg_match('#^https?://#', $this->apiUrl()) === 1 && $key !== false && \strlen($key) === \SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES;
    }
}
