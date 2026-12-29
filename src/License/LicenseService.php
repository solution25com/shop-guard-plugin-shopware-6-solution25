<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Solu1Guard25\Cloud\MonitorUrl;
use Solu1Guard25\Notification\AlertChannels;
use Solu1Guard25\Notification\RecipientResolver;

final class LicenseService
{
    public const STATE_NOT_CONFIGURED = 'not_configured';
    public const STATE_NOT_ACTIVATED = 'not_activated';
    public const STATE_ACTIVE = 'active';
    public const STATE_GRACE = 'grace';
    public const STATE_UNREACHABLE = 'unreachable';
    public const STATE_INACTIVE = 'inactive';
    public const STATE_REPLACED = 'replaced';
    public const STATE_INVALID = 'invalid';
    public const STATE_DISCONNECTED = 'disconnected';
    public const STATE_SHOP_LIMIT = 'shop_limit_reached';
    public const STATE_MOVED = 'moved';

    public const PLATFORM = 'shopware';

    public const PRODUCT = 'guard25-shopware';

    private const USABLE = [self::STATE_ACTIVE, self::STATE_GRACE];
    private const RETRY_BY_ACTIVATION = [self::STATE_ACTIVE, self::STATE_GRACE, self::STATE_INACTIVE, self::STATE_SHOP_LIMIT];
    private const REFRESH_BEFORE_SECONDS = 86400;
    private const KEY_PATTERN = '/^S25(SW)([0-9A-Z]{24})$/';
    private const LOCK = 's25_guard25_license';
    private const RECIPIENT_FEATURES = [Feature::EMAIL_ALERTS, Feature::OFFSITE_ALERTS, Feature::UPTIME_MONITORING, Feature::VULNERABILITY_ALERTS, Feature::SECURITY_REPORTS];
    private const MAX_RECIPIENTS = 10;
    private const MONITOR_FEATURES = [Feature::UPTIME_MONITORING, Feature::DOMAIN_MONITORING, Feature::BLOCKLIST_MONITORING, Feature::SCRIPT_MONITORING];
    private const MAX_CHANNELS = 5;

    public function __construct(
        private readonly LicenseStore $store,
        private readonly BackendClient $client,
        private readonly LicenseSettings $settings,
        private readonly LicenseKeyCipher $cipher,
        private readonly Entitlements $entitlements,
        private readonly TelemetryCollector $telemetry,
        private readonly InstallationId $installation,
        private readonly Connection $connection,
        private readonly LoggerInterface $securityLogger,
        private readonly string $shopwareVersion,
        private readonly ?MonitorUrl $monitorUrl = null,
        private readonly ?RecipientResolver $recipients = null,
        private readonly ?AlertChannels $channels = null,
    ) {
    }

    public static function normalizeKey(#[\SensitiveParameter] string $key): ?string
    {
        $compact = strtoupper((string) preg_replace('/[\s-]+/', '', $key));
        if (preg_match(self::KEY_PATTERN, $compact, $match) !== 1) {
            return null;
        }

        return 'S25-' . $match[1] . '-' . implode('-', str_split($match[2], 6));
    }

    public function isActive(): bool
    {
        return $this->entitlements->active();
    }

    public function requiresReauthentication(): bool
    {
        $row = $this->store->load();

        return $row !== null && \in_array((string) $row['status'], self::USABLE, true);
    }

    /** @return array{ok: bool, error?: string, status: array<string, mixed>} */
    public function activate(#[\SensitiveParameter] string $licenseKey, string $actor = 'CLI', ?bool $telemetryConsent = null): array
    {
        $key = self::normalizeKey($licenseKey);
        if ($key === null) {
            return $this->failure('invalid_license_key');
        }
        if (!$this->settings->isConfigured()) {
            return $this->failure(self::STATE_NOT_CONFIGURED);
        }
        $instanceId = $this->instanceId();
        if ($instanceId === null) {
            return $this->failure('shop_id_unavailable');
        }

        $response = $this->client->post('/v1/licenses/activate', $this->activationBody($key, $instanceId));
        if ($response['status'] !== 200) {
            return $this->failure($this->errorCode($response));
        }
        $token = (string) ($response['body']['token'] ?? '');
        $payload = AccessToken::verify($token, $this->settings->publicKey(), $instanceId, time());
        if ($payload === null) {
            return $this->failure('invalid_token');
        }

        $previous = $this->store->load();
        $previousKey = $previous === null ? null : $this->cipher->decrypt((string) $previous['license_key']);
        $replaced = $previousKey !== null && !hash_equals($previousKey, $key);
        if ($replaced) {
            $this->client->post('/v1/licenses/deactivate', ['licenseKey' => $previousKey, 'instanceId' => (string) $previous['instance_id'], 'product' => self::PRODUCT]);
        }
        $consent = $telemetryConsent ?? (bool) ($previous['telemetry_consent'] ?? false);
        $this->store->save([
            'license_key' => $this->cipher->encrypt($key),
            'instance_id' => $instanceId,
            'telemetry_consent' => $consent ? 1 : 0,
            'activated_at' => LicenseStore::now(),
        ] + $this->licenseColumns($response['body'], $token, $payload, $this->hint($key)));
        $this->entitlements->reset();
        $this->securityLogger->info('guard25 license activated', [
            'event' => $replaced ? 'license.replaced' : 'license.activated',
            'target' => $this->hint($key),
            'old_value' => $replaced ? $this->hint($previousKey) : null,
            'new_value' => (string) $payload['pln'],
            'result' => (string) $payload['st'],
            'actor' => $actor,
            'severity' => $replaced ? 'high' : 'info',
        ]);

        return ['ok' => true, 'status' => $this->status()];
    }

    /** @return array{ok: bool, error?: string, status: array<string, mixed>} */
    public function deactivate(string $actor = 'CLI', string $source = 'CLI', bool $force = false): array
    {
        $row = $this->store->load();
        if ($row === null) {
            return ['ok' => true, 'status' => $this->status()];
        }
        $key = $this->cipher->decrypt((string) $row['license_key']);
        if ($key !== null && $this->settings->isConfigured()) {
            $response = $this->client->post('/v1/licenses/deactivate', ['licenseKey' => $key, 'instanceId' => (string) $row['instance_id'], 'product' => self::PRODUCT]);
            if (!$force && !\in_array($response['status'], [204, 404], true)
                && !\in_array((string) $row['status'], [self::STATE_DISCONNECTED, self::STATE_REPLACED, self::STATE_INVALID], true)) {
                return $this->failure($this->errorCode($response));
            }
        }
        $this->store->clear();
        $this->entitlements->reset();
        $this->securityLogger->warning('guard25 license disconnected', [
            'event' => 'license.deactivated',
            'target' => (string) $row['key_hint'],
            'old_value' => (string) ($row['plan_name'] ?? $row['plan_id'] ?? ''),
            'actor' => $actor,
            'source' => $source,
            'severity' => \in_array((string) $row['status'], self::USABLE, true) ? 'high' : 'medium',
        ]);

        return ['ok' => true, 'status' => $this->status()];
    }

    public function setTelemetryConsent(bool $consent, string $actor): bool
    {
        $row = $this->store->load();
        if ($row === null) {
            return false;
        }
        $this->store->update(['telemetry_consent' => $consent ? 1 : 0], (string) $row['license_key']);
        $this->securityLogger->info('guard25 usage data sharing changed', [
            'event' => 'license.telemetry_changed', 'new_value' => $consent ? 'on' : 'off', 'actor' => $actor,
        ]);

        return true;
    }

    public function checkIn(bool $reconnect = false): string
    {
        if (!$this->acquireLock()) {
            $row = $this->store->load();

            return $row === null ? self::STATE_NOT_ACTIVATED : (string) $row['status'];
        }
        try {
            return $this->checkInLocked($reconnect);
        } finally {
            $this->releaseLock();
            $this->entitlements->reset();
        }
    }

    public function checkInDue(int $seconds): bool
    {
        $row = $this->store->load();
        if ($row === null || !$this->settings->isConfigured()) {
            return false;
        }
        if (!\in_array((string) $row['status'], self::RETRY_BY_ACTIVATION, true)) {
            return false;
        }
        if ($this->moved($row)) {
            return true;
        }
        $last = self::timestamp($row['last_checked_at'] ?? null);

        return $last === null || time() - $last >= $seconds;
    }

    public function accessToken(bool $forceRefresh = false, bool $allowRefresh = true): ?string
    {
        if (!$this->settings->isConfigured()) {
            return null;
        }
        $row = $this->store->load();
        if ($row === null) {
            return null;
        }
        $payload = $forceRefresh ? null : $this->verifiedPayload($row);
        if (!$allowRefresh) {
            return $payload !== null ? (string) $row['token'] : null;
        }
        if ($payload !== null && (int) $payload['exp'] - time() > self::REFRESH_BEFORE_SECONDS) {
            return (string) $row['token'];
        }
        $this->checkIn();
        $row = $this->store->load();
        if ($row === null) {
            return null;
        }

        return $this->verifiedPayload($row) !== null ? (string) $row['token'] : null;
    }

    /** @return array<string, mixed> */
    public function status(): array
    {
        $row = $this->store->load();
        if (!$this->settings->isConfigured()) {
            $state = self::STATE_NOT_CONFIGURED;
        } elseif ($row === null) {
            $state = self::STATE_NOT_ACTIVATED;
        } else {
            $state = (string) $row['status'];
            if (\in_array($state, self::USABLE, true) && $this->moved($row)) {
                $state = self::STATE_MOVED;
            } elseif (\in_array($state, self::USABLE, true) && $this->verifiedPayload($row) === null) {
                $state = self::STATE_UNREACHABLE;
            }
        }
        $features = $row === null ? [] : json_decode((string) ($row['features'] ?? '[]'), true);

        return [
            'state' => $state,
            'active' => \in_array($state, self::USABLE, true),
            'plan' => $row === null || $row['plan_id'] === null ? null : ['id' => (string) $row['plan_id'], 'name' => (string) ($row['plan_name'] ?? $row['plan_id'])],
            'features' => \in_array($state, self::USABLE, true) ? $this->entitlements->features() : [],
            'planFeatures' => \is_array($features) ? array_values(array_filter($features, 'is_string')) : [],
            'keyHint' => $row['key_hint'] ?? null,
            'licensedTo' => $row['licensed_to'] ?? null,
            'instanceId' => $this->instanceId() ?? ($row['instance_id'] ?? null),
            'shopsUsed' => $row === null || $row['shops_used'] === null ? null : (int) $row['shops_used'],
            'paidUntil' => $row['paid_until'] ?? null,
            'graceUntil' => $row['grace_until'] ?? null,
            'tokenExpiresAt' => $row['token_expires_at'] ?? null,
            'activatedAt' => $row['activated_at'] ?? null,
            'lastCheckedAt' => $row['last_checked_at'] ?? null,
            'lastError' => $row['last_error'] ?? null,
            'telemetryConsent' => (bool) ($row['telemetry_consent'] ?? false),
            'reauthRequired' => $row !== null && \in_array((string) $row['status'], self::USABLE, true),
        ];
    }

    private function checkInLocked(bool $reconnect): string
    {
        $row = $this->store->load();
        if ($row === null) {
            return self::STATE_NOT_ACTIVATED;
        }
        $previousStatus = (string) $row['status'];
        $storedKey = (string) $row['license_key'];
        $instanceId = $this->instanceId();
        if (!$this->settings->isConfigured() || $instanceId === null) {
            return $previousStatus;
        }

        if ($this->verifiedPayload($row) !== null) {
            $response = $this->client->post('/v1/licenses/check-in', $this->checkInBody($row), (string) $row['token']);
        } elseif (\in_array($previousStatus, self::RETRY_BY_ACTIVATION, true) || $reconnect) {
            $key = $this->cipher->decrypt($storedKey);
            if ($key === null) {
                $updated = $this->store->update(['status' => self::STATE_INVALID, 'token' => null, 'token_expires_at' => null, 'last_error' => 'license_key_unreadable', 'last_checked_at' => LicenseStore::now()], $storedKey);

                return $this->recordChange($row, self::STATE_INVALID, $updated);
            }
            $response = $this->client->post('/v1/licenses/activate', $this->activationBody($key, $instanceId));
        } else {
            return $previousStatus;
        }

        if ($response['status'] === 200) {
            $token = (string) ($response['body']['token'] ?? '');
            $payload = AccessToken::verify($token, $this->settings->publicKey(), $instanceId, time());
            if ($payload === null) {
                $this->store->update(['last_checked_at' => LicenseStore::now(), 'last_error' => 'invalid_token'], $storedKey);

                return $previousStatus;
            }
            $updated = $this->store->update(['instance_id' => $instanceId] + $this->licenseColumns($response['body'], $token, $payload, (string) $row['key_hint']), $storedKey);

            return $this->recordChange($row, (string) $payload['st'], $updated);
        }

        $code = $this->errorCode($response);
        $status = match (true) {
            $response['status'] === 401 && ($response['body']['error']['code'] ?? null) === 'invalid_token' => self::STATE_DISCONNECTED,
            $code === 'license_inactive' => self::STATE_INACTIVE,
            $code === 'license_key_replaced' => self::STATE_REPLACED,
            $code === 'license_not_found', $code === 'wrong_platform' => self::STATE_INVALID,
            $code === 'shop_limit_reached' => self::STATE_SHOP_LIMIT,
            default => null,
        };
        if ($status === null) {
            $this->store->update(['last_checked_at' => LicenseStore::now(), 'last_error' => $code], $storedKey);

            return $previousStatus;
        }
        $updated = $this->store->update([
            'status' => $status, 'token' => null, 'token_expires_at' => null,
            'last_checked_at' => LicenseStore::now(), 'last_error' => $code,
        ], $storedKey);

        return $this->recordChange($row, $status, $updated);
    }

    /** @param array<string, mixed> $row */
    private function recordChange(array $row, string $status, bool $updated): string
    {
        $previous = (string) $row['status'];
        if ($updated && $status !== $previous) {
            $usable = \in_array($status, self::USABLE, true);
            $this->securityLogger->warning('guard25 license status changed', [
                'event' => 'license.status_changed',
                'target' => (string) $row['key_hint'],
                'old_value' => $previous,
                'new_value' => $status,
                'severity' => $usable ? 'low' : 'high',
            ]);
        }

        return $status;
    }

    /**
     * @param array<string, mixed> $body
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function licenseColumns(array $body, string $token, array $payload, string $fallbackHint): array
    {
        $license = \is_array($body['license'] ?? null) ? $body['license'] : [];
        $plan = \is_array($license['plan'] ?? null) ? $license['plan'] : [];
        $features = array_values(array_filter(
            \is_array($plan['features'] ?? null) ? $plan['features'] : $payload['feat'],
            static fn (mixed $feature): bool => \is_string($feature) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $feature) === 1,
        ));

        return [
            'key_hint' => self::text($license['keyHint'] ?? null, 64) ?? $fallbackHint,
            'status' => (string) $payload['st'],
            'plan_id' => self::text($plan['id'] ?? $payload['pln'], 32),
            'plan_name' => self::text($plan['name'] ?? null, 64),
            'shop_limit' => null,
            'shops_used' => \is_int($license['shopsUsed'] ?? null) ? max(0, $license['shopsUsed']) : null,
            'features' => (string) json_encode($features),
            'licensed_to' => self::text($license['licensedTo'] ?? null, 255),
            'paid_until' => self::dateOrNull($license['paidUntil'] ?? null),
            'grace_until' => self::dateOrNull($license['graceUntil'] ?? null),
            'token' => $token,
            'token_expires_at' => gmdate('Y-m-d H:i:s.000', (int) $payload['exp']),
            'last_checked_at' => LicenseStore::now(),
            'last_error' => null,
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>|null
     */
    private function verifiedPayload(array $row): ?array
    {
        $token = $row['token'] ?? null;
        if (!\is_string($token) || $token === '' || !\in_array((string) $row['status'], self::USABLE, true)) {
            return null;
        }

        $instanceId = $this->instanceId();
        if ($instanceId === null || !hash_equals($instanceId, (string) $row['instance_id'])) {
            return null;
        }

        return AccessToken::verify($token, $this->settings->publicKey(), $instanceId, time());
    }

    /** @param array<string, mixed> $row */
    private function moved(array $row): bool
    {
        $instanceId = $this->instanceId();

        return $instanceId !== null && !hash_equals($instanceId, (string) $row['instance_id']);
    }

    /** @return array<string, string> */
    private function activationBody(#[\SensitiveParameter] string $key, string $instanceId): array
    {
        return ['licenseKey' => $key, 'instanceId' => $instanceId, 'platform' => self::PLATFORM, 'product' => self::PRODUCT] + $this->environment();
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function checkInBody(array $row): array
    {
        $body = $this->environment();
        if ($this->monitorUrl !== null && array_filter(self::MONITOR_FEATURES, $this->entitlements->allows(...)) !== []) {
            $url = $this->monitorUrl->get();
            if ($url !== null) {
                $body['monitorUrl'] = $url;
            }
        }
        if ($this->recipients !== null && array_filter(self::RECIPIENT_FEATURES, $this->entitlements->allows(...)) !== []) {
            try {
                $body['alertRecipients'] = \array_slice(array_values(array_filter(
                    $this->recipients->explicit(),
                    static fn (string $email): bool => \strlen($email) <= 254,
                )), 0, self::MAX_RECIPIENTS);
            } catch (\Throwable) {
            }
        }
        if ($this->channels !== null && $this->entitlements->allows(Feature::ALERT_CHANNELS)) {
            try {
                $body['alertChannels'] = \array_slice($this->channels->payload(), 0, self::MAX_CHANNELS);
            } catch (\Throwable) {
            }
        }
        if ((bool) ($row['telemetry_consent'] ?? false)) {
            $telemetry = $this->telemetry->collect($this->entitlements->features());
            if ($telemetry !== []) {
                $body['telemetry'] = $telemetry;
            }
        }

        return $body;
    }

    /** @return array<string, string> */
    private function environment(): array
    {
        $host = InstallationId::host();
        try {
            $pluginVersion = $this->connection->fetchOne("SELECT `version` FROM `plugin` WHERE `name` = 'Solu1Guard25'");
        } catch (\Throwable) {
            $pluginVersion = null;
        }

        return array_filter([
            'platformVersion' => self::text($this->shopwareVersion, 255),
            'pluginVersion' => self::text($pluginVersion, 255),
            'domain' => self::text($host, 255),
        ], static fn (?string $value): bool => $value !== null);
    }

    /** @param array{status: int, body: array<string, mixed>} $response */
    private function errorCode(array $response): string
    {
        $code = $response['body']['error']['code'] ?? null;
        if (\is_string($code) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $code) === 1) {
            return $code;
        }

        return match ($response['status']) {
            400 => 'invalid_license_key',
            401 => 'invalid_token',
            403 => 'license_inactive',
            404 => 'license_not_found',
            409 => 'shop_limit_reached',
            429 => 'rate_limited',
            default => 'unavailable',
        };
    }

    private function instanceId(): ?string
    {
        return $this->installation->get();
    }

    private function hint(#[\SensitiveParameter] string $key): string
    {
        return substr($key, 0, 13) . '-******-******-******';
    }

    private function acquireLock(): bool
    {
        try {
            return (int) $this->connection->fetchOne('SELECT GET_LOCK(:name, 0)', ['name' => self::LOCK]) === 1;
        } catch (\Throwable) {
            return false;
        }
    }

    private function releaseLock(): void
    {
        try {
            $this->connection->fetchOne('SELECT RELEASE_LOCK(:name)', ['name' => self::LOCK]);
        } catch (\Throwable) {
        }
    }

    /** @return array{ok: bool, error: string, status: array<string, mixed>} */
    private function failure(string $error): array
    {
        return ['ok' => false, 'error' => $error, 'status' => $this->status()];
    }

    private static function text(mixed $value, int $max): ?string
    {
        if (!\is_string($value) || trim($value) === '') {
            return null;
        }

        return mb_substr(trim($value), 0, $max);
    }

    private static function timestamp(mixed $value): ?int
    {
        if (!\is_string($value) || $value === '') {
            return null;
        }
        $timestamp = strtotime($value . ' UTC');

        return $timestamp === false ? null : $timestamp;
    }

    private static function dateOrNull(mixed $value): ?string
    {
        if (!\is_string($value) || $value === '') {
            return null;
        }
        try {
            return (new \DateTimeImmutable($value))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s.000');
        } catch (\Throwable) {
            return null;
        }
    }
}
