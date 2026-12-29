<?php declare(strict_types=1);

namespace Solu1Guard25\Configuration;

final class SensitiveSettingCipher
{
    public const PREFIX = 'enc:v1:';

    public function __construct(#[\SensitiveParameter] private readonly string $appSecret)
    {
    }

    public static function isEncrypted(mixed $value): bool
    {
        return \is_string($value) && str_starts_with($value, self::PREFIX);
    }

    public function encrypt(#[\SensitiveParameter] string $plain): string
    {
        $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return self::PREFIX . base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, $this->key()));
    }

    public function reveal(mixed $stored): ?string
    {
        if (!\is_string($stored) || trim($stored) === '') {
            return null;
        }
        if (!self::isEncrypted($stored)) {
            return trim($stored);
        }
        $bytes = base64_decode(substr($stored, \strlen(self::PREFIX)), true);
        if (!\is_string($bytes) || \strlen($bytes) < \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + \SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            return null;
        }
        try {
            $plain = sodium_crypto_secretbox_open(substr($bytes, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($bytes, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $this->key());
        } catch (\Throwable) {
            return null;
        }

        return \is_string($plain) && $plain !== '' ? $plain : null;
    }

    private function key(): string
    {
        if ($this->appSecret === '') {
            throw new \RuntimeException('APP_SECRET is required to store sensitive guard25 settings');
        }

        return hash_hkdf('sha256', $this->appSecret, \SODIUM_CRYPTO_SECRETBOX_KEYBYTES, 'solution25-guard25:sensitive-setting');
    }
}
