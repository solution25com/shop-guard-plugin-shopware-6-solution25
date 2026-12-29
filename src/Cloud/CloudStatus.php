<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Solu1Guard25\Firewall\IpReputationStore;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final class CloudStatus
{
    private const CACHE_KEY = 's25_guard25_cloud_status';
    private const CACHE_SECONDS = 300;
    private const SECTIONS = ['offsiteLog', 'uptime', 'reports', 'vulnerabilities', 'ipReputation', 'alerts', 'domain', 'blocklists', 'scripts', 'alertChannels', 'virtualPatches'];
    private const UPTIME_STATES = ['up', 'down', 'unknown', 'unmonitorable'];
    private const CERTIFICATE_STATES = ['ok', 'expiring', 'expired', 'invalid', 'unknown'];
    private const DNS_STATES = ['ok', 'changed', 'unknown'];
    private const REGISTRATION_STATES = ['ok', 'expiring', 'unknown'];
    private const BLOCKLIST_STATES = ['clean', 'listed', 'unknown'];
    private const SCRIPT_STATES = ['ok', 'alert', 'learning', 'unknown'];
    private const CHANNEL_STATES = ['ok', 'failing', 'unknown'];
    private const CHANNEL_TYPES = ['slack', 'teams', 'webhook'];

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly Entitlements $entitlements,
        private readonly DetectionRules $rules,
        private readonly OffsiteLogForwarder $forwarder,
        private readonly IpReputationStore $reputation,
        private readonly CacheInterface $cache,
    ) {
    }

    /** @return array<string, mixed> */
    public function get(bool $fresh = false): array
    {
        if ($fresh) {
            $this->forget();
        }
        try {
            $remote = $this->cache->get(self::CACHE_KEY, function (ItemInterface $item): ?array {
                $remote = $this->remote();
                $item->expiresAfter($remote === null ? 30 : self::CACHE_SECONDS);

                return $remote;
            });
        } catch (\Throwable) {
            $remote = $this->remote();
        }
        $offsite = $this->forwarder->stateValue();
        $offsiteAllowed = $this->entitlements->allows(Feature::OFFSITE_LOG);
        $rulesVersion = $this->entitlements->allows(Feature::FIREWALL) || $this->entitlements->allows(Feature::VIRTUAL_PATCHING) ? $this->rules->version() : null;

        return [
            'reachable' => \is_array($remote),
            'services' => \is_array($remote) ? $remote : array_fill_keys(self::SECTIONS, null),
            'local' => [
                'rulesVersion' => $rulesVersion,
                'offsiteLogEnabled' => $this->forwarder->enabled(),
                'offsiteLastSyncAt' => $offsiteAllowed && \is_int($offsite['lastSyncAt'] ?? null) ? gmdate('c', $offsite['lastSyncAt']) : null,
                'offsiteFailed' => $offsiteAllowed ? $this->forwarder->failedCount() : null,
                'reputationEntries' => $this->entitlements->allows(Feature::IP_REPUTATION) ? $this->reputation->count() : null,
                'virtualPatches' => $this->entitlements->allows(Feature::VIRTUAL_PATCHING) && $rulesVersion !== null ? \count($this->rules->virtualPatches()) : null,
            ],
        ];
    }

    public function forget(): void
    {
        try {
            $this->cache->delete(self::CACHE_KEY);
        } catch (\Throwable) {
        }
    }

    /** @return array<string, array<string, mixed>|null>|null */
    private function remote(): ?array
    {
        $response = $this->cloud->call('/v1/services/status', [], 5, 10);
        if ($response['outcome'] !== CloudClient::OK) {
            return null;
        }
        $body = $response['body'];
        $section = static fn (string $name): ?array => \is_array($body[$name] ?? null) ? $body[$name] : null;
        $offsite = $section('offsiteLog');
        $uptime = $section('uptime');
        $reports = $section('reports');
        $vulnerabilities = $section('vulnerabilities');
        $reputation = $section('ipReputation');
        $alerts = $section('alerts');

        return [
            'offsiteLog' => $offsite === null ? null : ['events' => self::int($offsite['events'] ?? null), 'lastEventAt' => self::date($offsite['lastEventAt'] ?? null)],
            'uptime' => $uptime === null ? null : [
                'state' => \in_array($uptime['state'] ?? null, self::UPTIME_STATES, true) ? $uptime['state'] : 'unknown',
                'url' => self::text($uptime['url'] ?? null, 255),
                'since' => self::date($uptime['since'] ?? null),
                'lastCheckedAt' => self::date($uptime['lastCheckedAt'] ?? null),
                'uptime24h' => self::percent($uptime['uptime24h'] ?? null),
                'uptime7d' => self::percent($uptime['uptime7d'] ?? null),
            ],
            'reports' => $reports === null ? null : ['lastSentAt' => self::date($reports['lastSentAt'] ?? null), 'nextAt' => self::date($reports['nextAt'] ?? null)],
            'vulnerabilities' => $vulnerabilities === null ? null : ['checkedAt' => self::date($vulnerabilities['checkedAt'] ?? null), 'affected' => self::int($vulnerabilities['affected'] ?? null)],
            'ipReputation' => $reputation === null ? null : ['entries' => self::int($reputation['entries'] ?? null)],
            'alerts' => $alerts === null ? null : [
                'recipients' => array_values(array_filter(array_map(
                    static fn (mixed $recipient): ?string => self::text($recipient, 255),
                    \array_slice(\is_array($alerts['recipients'] ?? null) ? array_values($alerts['recipients']) : [], 0, 10),
                ))),
                'fallback' => ($alerts['fallback'] ?? false) === true,
            ],
            'domain' => self::domain($section('domain')),
            'blocklists' => self::blocklists($section('blocklists')),
            'scripts' => self::scripts($section('scripts')),
            'alertChannels' => self::alertChannels($section('alertChannels')),
            'virtualPatches' => self::virtualPatches($section('virtualPatches')),
        ];
    }

    /**
     * @param array<string, mixed>|null $domain
     *
     * @return array<string, mixed>|null
     */
    private static function domain(?array $domain): ?array
    {
        if ($domain === null) {
            return null;
        }
        $part = static fn (string $name): array => \is_array($domain[$name] ?? null) ? $domain[$name] : [];
        $certificate = $part('certificate');
        $dns = $part('dns');
        $registration = $part('registration');

        return [
            'host' => self::text($domain['host'] ?? null, 255),
            'certificate' => [
                'state' => self::state($certificate['state'] ?? null, self::CERTIFICATE_STATES),
                'validTo' => self::date($certificate['validTo'] ?? null),
                'issuer' => self::text($certificate['issuer'] ?? null, 200),
                'daysLeft' => self::days($certificate['daysLeft'] ?? null),
                'checkedAt' => self::date($certificate['checkedAt'] ?? null),
            ],
            'dns' => [
                'state' => self::state($dns['state'] ?? null, self::DNS_STATES),
                'checkedAt' => self::date($dns['checkedAt'] ?? null),
                'changedAt' => self::date($dns['changedAt'] ?? null),
            ],
            'registration' => [
                'state' => self::state($registration['state'] ?? null, self::REGISTRATION_STATES),
                'expiresAt' => self::date($registration['expiresAt'] ?? null),
                'daysLeft' => self::days($registration['daysLeft'] ?? null),
                'checkedAt' => self::date($registration['checkedAt'] ?? null),
            ],
        ];
    }

    /**
     * @param array<string, mixed>|null $blocklists
     *
     * @return array<string, mixed>|null
     */
    private static function blocklists(?array $blocklists): ?array
    {
        if ($blocklists === null) {
            return null;
        }
        $lists = [];
        foreach (\array_slice(\is_array($blocklists['lists'] ?? null) ? array_values($blocklists['lists']) : [], 0, 10) as $list) {
            if (\is_array($list) && \in_array($list['id'] ?? null, ['browser', 'spam'], true)) {
                $lists[] = ['id' => $list['id'], 'state' => self::state($list['state'] ?? null, self::BLOCKLIST_STATES), 'since' => self::date($list['since'] ?? null)];
            }
        }

        return ['state' => self::state($blocklists['state'] ?? null, self::BLOCKLIST_STATES), 'checkedAt' => self::date($blocklists['checkedAt'] ?? null), 'lists' => $lists];
    }

    /**
     * @param array<string, mixed>|null $scripts
     *
     * @return array<string, mixed>|null
     */
    private static function scripts(?array $scripts): ?array
    {
        return $scripts === null ? null : [
            'state' => self::state($scripts['state'] ?? null, self::SCRIPT_STATES),
            'lastReportAt' => self::date($scripts['lastReportAt'] ?? null),
            'newItems' => self::int($scripts['newItems'] ?? null),
            'learningUntil' => self::date($scripts['learningUntil'] ?? null),
        ];
    }

    /**
     * @param array<string, mixed>|null $channels
     *
     * @return array<string, mixed>|null
     */
    private static function alertChannels(?array $channels): ?array
    {
        if ($channels === null) {
            return null;
        }
        $list = [];
        foreach (\array_slice(\is_array($channels['channels'] ?? null) ? array_values($channels['channels']) : [], 0, 5) as $channel) {
            if (!\is_array($channel) || !\in_array($channel['type'] ?? null, self::CHANNEL_TYPES, true)) {
                continue;
            }
            $error = $channel['lastError'] ?? null;
            $list[] = [
                'type' => $channel['type'],
                'host' => self::text($channel['host'] ?? null, 255),
                'state' => self::state($channel['state'] ?? null, self::CHANNEL_STATES),
                'lastDeliveredAt' => self::date($channel['lastDeliveredAt'] ?? null),
                'lastError' => \is_string($error) && preg_match('/^[a-z0-9_]{1,64}$/', $error) === 1 ? $error : null,
            ];
        }

        return ['channels' => $list];
    }

    /**
     * @param array<string, mixed>|null $patches
     *
     * @return array<string, mixed>|null
     */
    private static function virtualPatches(?array $patches): ?array
    {
        $version = $patches['version'] ?? null;

        return $patches === null ? null : [
            'available' => self::int($patches['available'] ?? null) ?? self::int($patches['active'] ?? null),
            'version' => \is_string($version) && preg_match('/^[A-Za-z0-9_.:-]{1,64}$/', $version) === 1 ? $version : null,
        ];
    }

    /** @param list<string> $allowed */
    private static function state(mixed $value, array $allowed): string
    {
        return \is_string($value) && \in_array($value, $allowed, true) ? $value : 'unknown';
    }

    private static function days(mixed $value): ?int
    {
        return \is_int($value) && $value >= -100000 && $value <= 100000 ? $value : null;
    }

    private static function int(mixed $value): ?int
    {
        return \is_int($value) && $value >= 0 ? $value : null;
    }

    private static function percent(mixed $value): ?float
    {
        return (\is_int($value) || \is_float($value)) && $value >= 0 && $value <= 100 ? round((float) $value, 2) : null;
    }

    private static function text(mixed $value, int $max): ?string
    {
        return \is_string($value) && $value !== '' ? mb_substr($value, 0, $max) : null;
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
