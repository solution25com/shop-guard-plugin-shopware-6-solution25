<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;

final class IpReputationStore
{
    public const MAX_ENTRIES = 100000;
    private const TABLE = 's25_guard25_ip_reputation';
    private const CHUNK = 500;

    public function __construct(private readonly Connection $connection)
    {
    }

    public function isListed(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }
        if (\strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $packed = substr($packed, 12);
        }
        try {
            $end = $this->connection->fetchOne(
                'SELECT `range_end` FROM `s25_guard25_ip_reputation` WHERE `family` = :family AND `range_start` <= :ip ORDER BY `range_start` DESC LIMIT 1',
                ['family' => \strlen($packed) === 4 ? 4 : 6, 'ip' => $packed],
                ['family' => ParameterType::INTEGER, 'ip' => ParameterType::BINARY],
            );
        } catch (\Throwable) {
            return false;
        }

        return \is_string($end) && \strlen($end) === \strlen($packed) && strcmp($end, $packed) >= 0;
    }

    public function count(): int
    {
        try {
            return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM `s25_guard25_ip_reputation`');
        } catch (\Throwable) {
            return 0;
        }
    }

    /** @param list<mixed> $entries */
    public function replace(array $entries): int
    {
        $ranges = self::merge(self::ranges($entries));
        $this->connection->transactional(function (Connection $connection) use ($ranges): void {
            $connection->executeStatement('DELETE FROM `s25_guard25_ip_reputation`');
            foreach (array_chunk($ranges, self::CHUNK) as $chunk) {
                $values = [];
                $params = [];
                $types = [];
                foreach ($chunk as $index => [$family, $start, $end]) {
                    $values[] = "(:f{$index}, :s{$index}, :e{$index})";
                    $params["f{$index}"] = $family;
                    $params["s{$index}"] = $start;
                    $params["e{$index}"] = $end;
                    $types["f{$index}"] = ParameterType::INTEGER;
                    $types["s{$index}"] = ParameterType::BINARY;
                    $types["e{$index}"] = ParameterType::BINARY;
                }
                $connection->executeStatement('INSERT INTO `s25_guard25_ip_reputation` (`family`, `range_start`, `range_end`) VALUES ' . implode(', ', $values), $params, $types);
            }
        });

        return \count($ranges);
    }

    public function clear(): void
    {
        $this->connection->executeStatement('DELETE FROM `s25_guard25_ip_reputation`');
    }

    /**
     * @param list<mixed> $entries
     *
     * @return list<array{0: int, 1: string, 2: string}>
     */
    public static function ranges(array $entries): array
    {
        $ranges = [];
        foreach (\array_slice($entries, 0, self::MAX_ENTRIES) as $entry) {
            if (!\is_string($entry)) {
                continue;
            }
            $range = self::range(trim($entry));
            if ($range !== null) {
                $ranges[] = $range;
            }
        }

        return $ranges;
    }

    /** @return array{0: int, 1: string, 2: string}|null */
    private static function range(string $entry): ?array
    {
        [$address, $prefix] = array_pad(explode('/', $entry, 2), 2, null);
        $packed = @inet_pton((string) $address);
        if ($packed === false) {
            return null;
        }
        $bits = \strlen($packed) * 8;
        if ($prefix === null) {
            $length = $bits;
        } elseif (ctype_digit($prefix) && (int) $prefix <= $bits) {
            $length = (int) $prefix;
        } else {
            return null;
        }
        if ($length < ($bits === 32 ? 8 : 16)) {
            return null;
        }
        $start = '';
        $end = '';
        for ($byte = 0; $byte < \strlen($packed); ++$byte) {
            $keep = max(0, min(8, $length - $byte * 8));
            $mask = $keep === 0 ? 0 : (0xFF << (8 - $keep)) & 0xFF;
            $value = \ord($packed[$byte]);
            $start .= \chr($value & $mask);
            $end .= \chr(($value & $mask) | (~$mask & 0xFF));
        }

        return [$bits === 32 ? 4 : 6, $start, $end];
    }

    /**
     * @param list<array{0: int, 1: string, 2: string}> $ranges
     *
     * @return list<array{0: int, 1: string, 2: string}>
     */
    private static function merge(array $ranges): array
    {
        usort($ranges, static fn (array $a, array $b): int => $a[0] <=> $b[0] ?: strcmp($a[1], $b[1]));
        $merged = [];
        foreach ($ranges as $range) {
            $last = $merged === [] ? null : $merged[\count($merged) - 1];
            if ($last !== null && $last[0] === $range[0] && strcmp($range[1], $last[2]) <= 0) {
                if (strcmp($range[2], $last[2]) > 0) {
                    $merged[\count($merged) - 1][2] = $range[2];
                }
                continue;
            }
            $merged[] = $range;
        }

        return $merged;
    }
}
