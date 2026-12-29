<?php declare(strict_types=1);

namespace Solu1Guard25\License;

final class AccessToken
{
    private const VERSION = 'v1';
    private const STATUSES = ['active', 'grace'];

    /** @return array{sid: string, st: string, pln: string, feat: list<string>, exp: int}&array<string, mixed>|null */
    public static function verify(string $token, string $publicKey, string $instanceId, int $now): ?array
    {
        $parts = explode('.', $token);
        if (\count($parts) !== 3 || $parts[0] !== self::VERSION || $instanceId === '') {
            return null;
        }
        $key = base64_decode($publicKey, true);
        $signature = self::base64Url($parts[2]);
        $json = self::base64Url($parts[1]);
        if ($key === false || \strlen($key) !== \SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $signature === null
            || \strlen($signature) !== \SODIUM_CRYPTO_SIGN_BYTES || $json === null) {
            return null;
        }
        if (!sodium_crypto_sign_verify_detached($signature, $parts[0] . '.' . $parts[1], $key)) {
            return null;
        }
        $payload = json_decode($json, true);
        if (!\is_array($payload) || ($payload['v'] ?? null) !== 1 || ($payload['prd'] ?? null) !== LicenseService::PRODUCT || !\is_string($payload['sid'] ?? null)
            || !hash_equals($instanceId, $payload['sid']) || !\is_int($payload['exp'] ?? null) || $payload['exp'] <= $now
            || !\in_array($payload['st'] ?? null, self::STATUSES, true) || !\is_string($payload['pln'] ?? null)
            || !\is_array($payload['feat'] ?? null)) {
            return null;
        }
        $payload['feat'] = array_values(array_filter($payload['feat'], static fn (mixed $feature): bool => \is_string($feature)));

        return $payload;
    }

    public static function base64Url(string $part): ?string
    {
        if ($part === '' || preg_match('/^[A-Za-z0-9_-]+$/', $part) !== 1) {
            return null;
        }
        $raw = base64_decode(strtr($part, '-_', '+/') . str_repeat('=', (4 - \strlen($part) % 4) % 4), true);

        return $raw === false ? null : $raw;
    }
}
