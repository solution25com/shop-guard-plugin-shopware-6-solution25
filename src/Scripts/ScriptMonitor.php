<?php declare(strict_types=1);

namespace Solu1Guard25\Scripts;

use Solu1Guard25\Cloud\CloudClient;

final class ScriptMonitor
{
    public const MAX_ITEMS = 50;
    private const STATUSES = ['new', 'known', 'approved'];
    private const MAX_LISTED = 1000;

    public function __construct(private readonly CloudClient $cloud)
    {
    }

    /** @return array{outcome: string, data: ?array<string, mixed>} */
    public function list(): array
    {
        $response = $this->cloud->call('/v1/scripts/list', [], 10, 15, false);
        if ($response['outcome'] !== CloudClient::OK) {
            return ['outcome' => $response['outcome'], 'data' => null];
        }
        $body = $response['body'];
        $scripts = [];
        foreach (\array_slice(\is_array($body['scripts'] ?? null) ? array_values($body['scripts']) : [], 0, self::MAX_LISTED) as $script) {
            $src = \is_array($script) ? self::url($script['src'] ?? null) : null;
            if ($src === null) {
                continue;
            }
            $scripts[] = [
                'src' => $src,
                'host' => self::host($script['host'] ?? null) ?? strtolower((string) parse_url($src, \PHP_URL_HOST)),
                'pages' => self::pages($script['pages'] ?? null),
                'integrity' => ($script['integrity'] ?? false) === true,
                'status' => self::status($script['status'] ?? null),
                'reason' => self::text($script['reason'] ?? null, 300),
                'approvedAt' => self::date($script['approvedAt'] ?? null),
                'sha256' => self::hash($script['sha256'] ?? null),
                'changedAt' => self::date($script['changedAt'] ?? null),
                'firstSeenAt' => self::date($script['firstSeenAt'] ?? null),
                'lastSeenAt' => self::date($script['lastSeenAt'] ?? null),
            ];
        }
        $inline = [];
        foreach (\array_slice(\is_array($body['inline'] ?? null) ? array_values($body['inline']) : [], 0, self::MAX_LISTED) as $item) {
            $hash = \is_array($item) ? self::hash($item['hash'] ?? null) : null;
            $page = \is_array($item) ? self::page($item['page'] ?? null) : null;
            if ($hash === null || $page === null) {
                continue;
            }
            $inline[] = [
                'page' => $page,
                'hash' => $hash,
                'status' => self::status($item['status'] ?? null),
                'reason' => self::text($item['reason'] ?? null, 300),
                'firstSeenAt' => self::date($item['firstSeenAt'] ?? null),
                'lastSeenAt' => self::date($item['lastSeenAt'] ?? null),
            ];
        }

        return ['outcome' => CloudClient::OK, 'data' => [
            'learningUntil' => self::date($body['learningUntil'] ?? null),
            'lastReportAt' => self::date($body['lastReportAt'] ?? null),
            'scripts' => $scripts,
            'inline' => $inline,
        ]];
    }

    /**
     * @param list<array{host?: string, src?: string, inline?: string}> $items
     *
     * @return string
     */
    public function approve(array $items, bool $approved, ?string $reason): string
    {
        $body = ['items' => $items, 'approved' => $approved];
        if ($reason !== null) {
            $body['reason'] = $reason;
        }

        return $this->cloud->call('/v1/scripts/approve', $body, 10, 15, false)['outcome'];
    }

    /**
     * @param mixed $items
     *
     * @return list<array{host?: string, src?: string, inline?: string}>|null
     */
    public static function items(mixed $items): ?array
    {
        if (!\is_array($items) || $items === [] || \count($items) > self::MAX_ITEMS) {
            return null;
        }
        $valid = [];
        foreach ($items as $item) {
            if (!\is_array($item) || \count($item) !== 1) {
                return null;
            }
            $key = (string) array_key_first($item);
            $value = $item[$key];
            $parsed = match ($key) {
                'host' => self::host($value),
                'src' => self::url($value),
                'inline' => self::hash($value),
                default => null,
            };
            if ($parsed === null) {
                return null;
            }
            $valid[] = [$key => $parsed];
        }

        return $valid;
    }

    public static function reason(mixed $reason): ?string
    {
        if (!\is_string($reason)) {
            return null;
        }
        $reason = trim((string) preg_replace('/\s+/u', ' ', $reason));
        $length = mb_strlen($reason);

        return $length >= 3 && $length <= 300 ? $reason : null;
    }

    private static function url(mixed $value): ?string
    {
        if (!\is_string($value) || $value === '' || \strlen($value) > 2048 || preg_match('/[\x00-\x20\x7F]/', $value) === 1) {
            return null;
        }
        $parts = parse_url($value);

        return \is_array($parts) && \in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true) && isset($parts['host']) ? $value : null;
    }

    private static function host(mixed $value): ?string
    {
        if (!\is_string($value)) {
            return null;
        }
        $host = strtolower(trim($value));

        return $host !== '' && \strlen($host) <= 253 && (filter_var($host, \FILTER_VALIDATE_DOMAIN, \FILTER_FLAG_HOSTNAME) !== false || filter_var(trim($host, '[]'), \FILTER_VALIDATE_IP) !== false) ? $host : null;
    }

    private static function hash(mixed $value): ?string
    {
        return \is_string($value) && preg_match('/^[0-9a-f]{64}$/D', $value) === 1 ? $value : null;
    }

    private static function page(mixed $value): ?string
    {
        return \is_string($value) && preg_match('/^[a-z][a-z0-9_]{0,31}$/D', $value) === 1 ? $value : null;
    }

    /** @return list<string> */
    private static function pages(mixed $value): array
    {
        return \is_array($value) ? \array_slice(array_values(array_unique(array_filter(array_map(self::page(...), $value)))), 0, 20) : [];
    }

    private static function status(mixed $value): string
    {
        return \is_string($value) && \in_array($value, self::STATUSES, true) ? $value : 'new';
    }

    private static function text(mixed $value, int $max): ?string
    {
        return \is_string($value) && trim($value) !== '' ? mb_substr(trim($value), 0, $max) : null;
    }

    private static function date(mixed $value): ?string
    {
        if (!\is_string($value) || $value === '') {
            return null;
        }
        try {
            return (new \DateTimeImmutable($value))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
        } catch (\Throwable) {
            return null;
        }
    }
}
