<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class ActivityHistory
{
    public const PATH = '/v1/activity/list';
    public const MAX_LIMIT = 100;
    private const MAX_CONTEXT_KEYS = 32;
    private const MAX_VALUE_LENGTH = 2000;

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly Entitlements $entitlements,
        private readonly OffsiteLogForwarder $forwarder,
    ) {
    }

    /** @return array{available: bool, reason: ?string, forwarding: bool, events: list<array<string, mixed>>, next: ?int} */
    public function page(?int $before, int $limit): array
    {
        $result = ['available' => false, 'reason' => null, 'forwarding' => $this->forwarder->enabled(), 'events' => [], 'next' => null];
        if (!$this->entitlements->allows(Feature::OFFSITE_LOG)) {
            return ['reason' => $this->entitlements->active() ? 'not_in_plan' : 'unlicensed'] + $result;
        }
        $body = ['limit' => max(1, min(self::MAX_LIMIT, $limit)), 'instanceOnly' => true];
        if ($before !== null && $before > 0) {
            $body['before'] = $before;
        }
        try {
            $response = $this->cloud->call(self::PATH, $body, 10, 15);
        } catch (\Throwable) {
            return ['reason' => 'unavailable'] + $result;
        }
        $reason = match ($response['outcome']) {
            CloudClient::OK => null,
            CloudClient::NOT_IN_PLAN => 'not_in_plan',
            CloudClient::UNLICENSED => 'unlicensed',
            CloudClient::RATE_LIMITED => 'rate_limited',
            default => 'unavailable',
        };
        $events = $response['body']['events'] ?? null;
        if ($reason !== null || !\is_array($events)) {
            return ['reason' => $reason ?? 'unavailable'] + $result;
        }
        $next = $response['body']['next'] ?? null;

        return [
            'available' => true,
            'reason' => null,
            'forwarding' => $result['forwarding'],
            'events' => array_values(array_filter(array_map(self::event(...), \array_slice($events, 0, self::MAX_LIMIT)))),
            'next' => \is_int($next) && $next > 0 ? $next : null,
        ];
    }

    /** @return array{id: int, event: string, occurredAt: ?string, receivedAt: ?string, context: array<string, string|int|float|bool|null>}|null */
    private static function event(mixed $event): ?array
    {
        if (!\is_array($event) || !\is_int($event['id'] ?? null) || !\is_string($event['event'] ?? null)
            || preg_match('/^[a-z0-9_.]{1,100}$/D', $event['event']) !== 1) {
            return null;
        }
        $context = [];
        foreach (\is_array($event['context'] ?? null) ? $event['context'] : [] as $key => $value) {
            if (\count($context) >= self::MAX_CONTEXT_KEYS) {
                break;
            }
            if (\is_string($key) && preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $key) === 1 && ($value === null || \is_scalar($value))) {
                $context[$key] = \is_string($value) ? mb_substr($value, 0, self::MAX_VALUE_LENGTH) : $value;
            }
        }

        return [
            'id' => $event['id'],
            'event' => $event['event'],
            'occurredAt' => self::time($event['occurredAt'] ?? null),
            'receivedAt' => self::time($event['receivedAt'] ?? null),
            'context' => $context,
        ];
    }

    private static function time(mixed $value): ?string
    {
        if (!\is_string($value) || $value === '') {
            return null;
        }
        try {
            return (new \DateTimeImmutable($value))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s.v');
        } catch (\Throwable) {
            return null;
        }
    }
}
