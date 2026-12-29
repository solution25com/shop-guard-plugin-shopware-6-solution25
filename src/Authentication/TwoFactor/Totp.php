<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication\TwoFactor;

/** RFC 6238, SHA-1, 30-second steps. */
final class Totp
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public function generateSecret(): string
    {
        $bytes = random_bytes(20);
        $bits = '';
        foreach (str_split($bytes) as $byte) {
            $bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
        }

        $secret = '';
        foreach (str_split($bits, 5) as $group) {
            $secret .= self::ALPHABET[bindec($group)];
        }

        return $secret;
    }

    public function code(string $secret, int $timestamp, int $digits = 6): string
    {
        if ($digits < 6 || $digits > 8 || $timestamp < 0) {
            throw new \InvalidArgumentException('Invalid TOTP parameters');
        }

        $step = intdiv($timestamp, 30);
        $counter = pack('N2', ($step >> 32) & 0xffffffff, $step & 0xffffffff);
        $hash = hash_hmac('sha1', $counter, $this->decodeSecret($secret), true);
        $offset = ord($hash[19]) & 0x0f;
        $binary = unpack('N', substr($hash, $offset, 4))[1] & 0x7fffffff;

        return str_pad((string) ($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    /** Returns the accepted time step; callers must persist it atomically to reject replay. */
    public function matchStep(string $secret, string $code, int $timestamp, int $lastAcceptedStep): ?int
    {
        if (!preg_match('/^[0-9]{6}$/D', $code) || $timestamp < 0) {
            return null;
        }

        $currentStep = intdiv($timestamp, 30);
        for ($step = max(0, $currentStep - 1); $step <= $currentStep + 1; ++$step) {
            if ($step <= $lastAcceptedStep) {
                continue;
            }
            if (hash_equals($this->code($secret, $step * 30), $code)) {
                return $step;
            }
        }

        return null;
    }

    private function decodeSecret(string $secret): string
    {
        $secret = strtoupper(str_replace(' ', '', $secret));
        if ($secret === '' || preg_match('/[^A-Z2-7]/', $secret)) {
            throw new \InvalidArgumentException('Invalid TOTP secret');
        }

        $bits = '';
        foreach (str_split($secret) as $letter) {
            $bits .= str_pad(decbin(strpos(self::ALPHABET, $letter)), 5, '0', STR_PAD_LEFT);
        }

        $bytes = '';
        foreach (str_split($bits, 8) as $group) {
            if (strlen($group) === 8) {
                $bytes .= chr(bindec($group));
            }
        }

        return $bytes;
    }
}
