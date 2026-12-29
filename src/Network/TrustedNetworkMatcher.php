<?php declare(strict_types=1);

namespace Solu1Guard25\Network;

use Symfony\Component\HttpFoundation\IpUtils;

final class TrustedNetworkMatcher
{
    /** @return list<string> */
    public function parseEntries(string $value): array
    {
        $entries = preg_split('/[\r\n,]+/', $value) ?: [];

        return array_values(array_filter(array_map('trim', $entries), $this->isValidEntry(...)));
    }

    /** @param list<string> $entries */
    public function matches(?string $clientIp, array $entries): bool
    {
        if ($clientIp === null || filter_var($clientIp, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        foreach ($entries as $entry) {
            if ($this->isValidEntry($entry) && IpUtils::checkIp($clientIp, $entry)) {
                return true;
            }
        }

        return false;
    }

    public function isValidEntry(string $entry): bool
    {
        $parts = explode('/', $entry);
        if (count($parts) > 2 || filter_var($parts[0], FILTER_VALIDATE_IP) === false) {
            return false;
        }

        if (count($parts) === 1) {
            return true;
        }

        $maxBits = filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? 32 : 128;

        return ctype_digit($parts[1]) && (int) $parts[1] <= $maxBits;
    }
}
