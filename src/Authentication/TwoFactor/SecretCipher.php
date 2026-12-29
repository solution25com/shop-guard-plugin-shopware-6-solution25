<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication\TwoFactor;

final class SecretCipher
{
    public const ENV = 'APP_SECRET';

    public function __construct(#[\SensitiveParameter] private readonly ?string $appSecret = null)
    {
    }

    public function isConfigured(): bool
    {
        try {
            $this->masterKey();

            return true;
        } catch (\RuntimeException) {
            return false;
        }
    }

    public function encrypt(string $plaintext): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return base64_encode($nonce . sodium_crypto_secretbox($plaintext, $nonce, $this->subkey('totp-secret-encryption')));
    }

    public function decrypt(string $encoded): string
    {
        $bytes = base64_decode($encoded, true);
        if (!is_string($bytes) || strlen($bytes) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            throw new \RuntimeException('Invalid encrypted secret');
        }

        $nonce = substr($bytes, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plaintext = sodium_crypto_secretbox_open(substr($bytes, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $nonce, $this->subkey('totp-secret-encryption'));
        if ($plaintext === false) {
            throw new \RuntimeException('Invalid encrypted secret');
        }

        return $plaintext;
    }

    public function hashRecoveryCode(string $code): string
    {
        $normalized = strtoupper((string) preg_replace('/[\s-]/', '', $code));

        return hash_hmac('sha256', $normalized, $this->subkey('recovery-code-hmac'));
    }

    private function subkey(string $purpose): string
    {
        return hash_hkdf('sha256', $this->masterKey(), 32, 'solution25-security:' . $purpose);
    }

    private function masterKey(): string
    {
        $appSecret = $this->appSecret ?? $_SERVER[self::ENV] ?? $_ENV[self::ENV] ?? getenv(self::ENV);
        if (!is_string($appSecret) || trim($appSecret) === '') {
            throw new \RuntimeException(self::ENV . ' is required');
        }

        return hash_hkdf('sha256', $appSecret, SODIUM_CRYPTO_SECRETBOX_KEYBYTES, 'solution25-guard25:two-factor-master-key');
    }
}
