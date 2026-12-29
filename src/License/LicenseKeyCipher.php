<?php declare(strict_types=1);

namespace Solu1Guard25\License;

final class LicenseKeyCipher
{
    public function __construct(#[\SensitiveParameter] private readonly string $appSecret)
    {
    }

    public function encrypt(#[\SensitiveParameter] string $licenseKey): string
    {
        $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return base64_encode($nonce . sodium_crypto_secretbox($licenseKey, $nonce, $this->key()));
    }

    public function decrypt(string $encoded): ?string
    {
        $bytes = base64_decode($encoded, true);
        if (!\is_string($bytes) || \strlen($bytes) < \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + \SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            return null;
        }
        $plain = sodium_crypto_secretbox_open(substr($bytes, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($bytes, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $this->key());

        return $plain === false ? null : $plain;
    }

    private function key(): string
    {
        if ($this->appSecret === '') {
            throw new \RuntimeException('APP_SECRET is required to store the guard25 license key');
        }

        return hash_hkdf('sha256', $this->appSecret, \SODIUM_CRYPTO_SECRETBOX_KEYBYTES, 'solution25-guard25:license-key');
    }
}
