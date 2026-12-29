<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication\TwoFactor;

final class RecoveryCodes
{
    /** @return list<string> */
    public function generate(): array
    {
        $codes = [];
        for ($i = 0; $i < 10; ++$i) {
            $hex = strtoupper(bin2hex(random_bytes(10)));
            $codes[] = implode('-', str_split($hex, 5));
        }

        return $codes;
    }
}
