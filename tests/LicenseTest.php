<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Psr\Log\NullLogger;
use Shopware\Core\Framework\App\ShopId\ShopId;
use Shopware\Core\Framework\App\ShopId\ShopIdProvider;
use Solu1Guard25\Audit\SecurityLogger;
use Solu1Guard25\License\AccessToken;
use Solu1Guard25\License\BackendClient;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\License\LicenseKeyCipher;
use Solu1Guard25\License\LicenseService;
use Solu1Guard25\License\LicenseSettings;
use Solu1Guard25\License\LicenseStore;
use Solu1Guard25\License\TelemetryCollector;
use Solu1Guard25\Scanner\CloudThreatClient;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    $public = (string) $_SERVER[LicenseSettings::PUBLIC_KEY_ENV];
    $rawShopId = 'testShop' . bin2hex(random_bytes(4));
    $shopIds = new class ($rawShopId) extends ShopIdProvider {
        public function __construct(private readonly string $fixedId)
        {
        }

        public function getShopId(): ShopId
        {
            return ShopId::v2($this->fixedId);
        }
    };
    $installation = new Solu1Guard25\License\InstallationId($shopIds);
    $shopId = (string) $installation->get();
    $e(str_starts_with($shopId, $rawShopId . '-'), 'Installation ID not derived from the shop ID');
    $premium = Feature::ALL;
    $pro = ['ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'security_scan', 'firewall', 'email_alerts', 'vulnerability_alerts', 'security_reports'];
    $token = static fn (array $features = Feature::ALL, ?int $exp = null, string $status = 'active', string $plan = 'enterprise', ?string $sid = null): string
        => $t->licenseToken($sid ?? $shopId, $features, $plan, $exp, $status);

    $e(AccessToken::verify($token(), $public, $shopId, time()) !== null, 'Valid token rejected');
    $e(AccessToken::verify($token(exp: time() - 1), $public, $shopId, time()) === null, 'Expired token accepted');
    $e(AccessToken::verify($token(), $public, 'otherShop', time()) === null, 'Token for another installation accepted');
    $e(AccessToken::verify($token(status: 'inactive'), $public, $shopId, time()) === null, 'Token with an unusable status accepted');
    foreach (['guard25-wordpress', 'guard25'] as $otherProduct) {
        $foreign = KernelTestHelper::signLicenseToken($t->licenseSecretKey, $shopId, Feature::ALL, product: $otherProduct);
        $e(AccessToken::verify($foreign, $public, $shopId, time()) === null, 'Token for product ' . $otherProduct . ' accepted');
    }
    $e(AccessToken::verify($token(), base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair())), $shopId, time()) === null, 'Token signed with another key accepted');
    [$head, $payload, $signature] = explode('.', $token($pro));
    $forged = rtrim(strtr(base64_encode((string) json_encode(array_merge(json_decode((string) base64_decode(strtr($payload, '-_', '+/')), true), ['feat' => Feature::ALL]))), '+/', '-_'), '=');
    $e(AccessToken::verify($head . '.' . $forged . '.' . $signature, $public, $shopId, time()) === null, 'Token with forged features accepted');
    $e(AccessToken::verify('garbage', $public, $shopId, time()) === null, 'Malformed token accepted');

    $e(LicenseService::normalizeKey('s25 sw abcdef ghjkmn pqrstv wxyz12') === 'S25-SW-ABCDEF-GHJKMN-PQRSTV-WXYZ12', 'Key not normalized');
    $e(LicenseService::normalizeKey('S25-G25-ABCDEF-GHJKMN-PQRSTV-WXYZ12') === null && LicenseService::normalizeKey('S25-SG-ABCDEF-GHJKMN-PQRSTV-WXYZ12') === null, 'Retired key prefix accepted');
    $e(LicenseService::normalizeKey('S25-WP-ABCDEF-GHJKMN-PQRSTV-WXYZ12') === null, 'WordPress key accepted');
    $e(LicenseService::normalizeKey('SW-ABCDEF-GHJKMN-PQRSTV-WXYZ12') === null && LicenseService::normalizeKey('S25-SW-ABC') === null && LicenseService::normalizeKey('S25-XX-ABCDEF-GHJKMN-PQRSTV-WXYZ12') === null, 'Malformed key accepted');

    $requests = [];
    $replies = [];
    $http = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, &$replies): MockResponse {
        $requests[] = ['url' => $url, 'body' => json_decode((string) ($options['body'] ?? '{}'), true), 'auth' => implode(' ', array_filter($options['headers'] ?? [], static fn ($h) => str_starts_with((string) $h, 'Authorization')))];
        $reply = array_shift($replies) ?? [503, []];

        return new MockResponse($reply[0] === 204 ? '' : (string) json_encode($reply[1]), ['http_code' => $reply[0]]);
    });
    $settings = new LicenseSettings();
    $store = new LicenseStore($db);
    $cipher = new LicenseKeyCipher('test-app-secret');
    $entitlements = new Entitlements($store, $settings, $installation);
    $backend = new BackendClient($http, $settings);
    $logger = new SecurityLogger($db, new NullLogger(), $t->kernel->getContainer()->get('event_dispatcher'));
    $license = new LicenseService($store, $backend, $settings, $cipher, $entitlements, new TelemetryCollector($db), $installation, $db, $logger, '6.7.16.2');
    $lastRequest = static function () use (&$requests): array {
        return $requests[\count($requests) - 1];
    };
    $body = static fn (string $tokenValue, array $features = Feature::ALL, string $plan = 'enterprise'): array => [
        'token' => $tokenValue, 'expiresAt' => gmdate('c', time() + 72 * 3600),
        'license' => ['status' => 'active', 'product' => 'guard25-shopware', 'plan' => ['id' => $plan, 'name' => ucfirst($plan), 'features' => $features],
            'paidUntil' => gmdate('c', time() + 300 * 86400), 'graceUntil' => null, 'keyHint' => 'S25-SW-ABCDEF-******-******-******', 'licensedTo' => 'owner@example.test', 'shopsUsed' => 1],
    ];

    $t->license(null);
    $activatedBefore = $t->auditCount('license.activated');
    $changedBefore = $t->auditCount('license.status_changed');

    $e($license->status()['state'] === LicenseService::STATE_NOT_ACTIVATED && !$entitlements->active(), 'Fresh install not reported as not activated');
    $e($license->activate('not-a-key')['error'] === 'invalid_license_key' && $requests === [], 'Malformed key sent to the backend');

    $key = 'S25-SW-ABCDEF-GHJKMN-PQRSTV-WXYZ12';
    $replies[] = [404, ['error' => ['code' => 'wrong_platform', 'message' => 'x']]];
    $e($license->activate($key)['error'] === 'wrong_platform' && $store->load() === null, 'Key of another platform not reported');
    $requests = [];
    $replies[] = [409, ['error' => ['code' => 'shop_limit_reached', 'message' => 'x']]];
    $result = $license->activate(strtolower(str_replace('-', '', $key)));
    $e(!$result['ok'] && $result['error'] === 'shop_limit_reached', 'Shop limit not reported: ' . json_encode($result));
    $first = $requests[0];
    $e($first['body']['licenseKey'] === $key && $first['body']['instanceId'] === $shopId && $first['body']['platform'] === 'shopware' && $first['body']['product'] === 'guard25-shopware'
        && $first['body']['platformVersion'] === '6.7.16.2' && str_ends_with($first['url'], '/v1/licenses/activate'), 'Activation request wrong: ' . json_encode($first));

    $replies[] = [200, $body($token(exp: time() - 10))];
    $e($license->activate($key)['error'] === 'invalid_token' && $store->load() === null, 'Invalid token stored');

    $replies[] = [200, $body($token($pro, plan: 'pro'), $pro, 'pro')];
    $result = $license->activate($key, 'tester', false);
    $status = $license->status();
    $e($result['ok'] && $status['state'] === 'active' && $status['active'] && $status['plan']['id'] === 'pro' && $status['keyHint'] === 'S25-SW-ABCDEF-******-******-******'
        && $status['licensedTo'] === 'owner@example.test' && $status['instanceId'] === $shopId, 'Activation not stored: ' . json_encode($status));
    $e(!str_contains((string) json_encode($status), $key), 'Status exposes the license key');
    $stored = (string) $store->load()['license_key'];
    $e(!str_contains($stored, 'ABCDEF') && $cipher->decrypt($stored) === $key && (new LicenseKeyCipher('other-secret'))->decrypt($stored) === null, 'License key not stored encrypted');
    $e($entitlements->active() && $entitlements->allows(Feature::TWO_FACTOR) && !$entitlements->allows(Feature::CLOUD_CHECK) && $entitlements->plan() === 'pro', 'Pro features not applied');
    $e($t->auditCount('license.activated') === $activatedBefore + 1
        && !str_contains((string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'license.activated' ORDER BY id DESC LIMIT 1"), 'GHJKMN'), 'Activation not audited or key logged');

    $threat = new CloudThreatClient(new Solu1Guard25\Cloud\CloudClient($backend, $license));
    $before = \count($requests);
    $replies[] = [200, $body($token($pro, plan: 'pro'), $pro, 'pro')];
    $license->checkIn();
    $checkIn = $lastRequest();
    $e(\count($requests) === $before + 1 && str_ends_with($checkIn['url'], '/v1/licenses/check-in') && str_contains($checkIn['auth'], 'Bearer v1.')
        && !isset($checkIn['body']['telemetry']) && !isset($checkIn['body']['licenseKey']), 'Check-in wrong or sent usage data without consent: ' . json_encode($checkIn));
    $license->setTelemetryConsent(true, 'tester');
    $replies[] = [200, $body($token($pro, plan: 'pro'), $pro, 'pro')];
    $license->checkIn();
    $telemetry = $lastRequest()['body']['telemetry'] ?? null;
    $e(\is_array($telemetry) && \in_array('two_factor', $telemetry['protections'], true) && isset($telemetry['counts']['open_findings']), 'Usage data not sent with consent: ' . json_encode($telemetry));

    $replies[] = [200, $body($token(), $premium)];
    $license->checkIn();
    $e($entitlements->allows(Feature::CLOUD_CHECK) && $license->status()['plan']['id'] === 'enterprise', 'Upgrade not applied on check-in');

    $before = \count($requests);
    $e($license->accessToken() !== null && \count($requests) === $before, 'Fresh token refreshed or missing');
    $db->executeStatement('UPDATE s25_guard25_license SET token = :t', ['t' => $token(exp: time() + 3600)]);
    $entitlements->reset();
    $replies[] = [200, $body($token(), $premium)];
    $e($license->accessToken() !== null && \count($requests) === $before + 1, 'Expiring token not refreshed');

    $sha = str_repeat('a', 64);
    $replies[] = [200, ['results' => [$sha => ['verdict' => 'malicious', 'malicious' => 7, 'suspicious' => 1], str_repeat('b', 64) => ['verdict' => 'bogus']], 'quota' => ['used' => 1, 'limit' => 5000]]];
    $check = $threat->check([$sha, 'not-a-hash']);
    $e($check['status'] === 'ok' && $check['results'][$sha]['malicious'] === 7 && \count($check['results']) === 1, 'Threat results not parsed: ' . json_encode($check));
    $e($lastRequest()['body']['hashes'] === [$sha] && str_ends_with($lastRequest()['url'], '/v1/threat-check'), 'Threat request wrong');

    $db->executeStatement('UPDATE s25_guard25_license SET token = :t, token_expires_at = :past', ['t' => $token(exp: time() - 60), 'past' => gmdate('Y-m-d H:i:s.000', time() - 60)]);
    $entitlements->reset();
    $e($license->status()['state'] === LicenseService::STATE_UNREACHABLE && !$entitlements->active(), 'Expired token still active');
    $replies[] = [200, $body($token(), $premium)];
    $license->checkIn();
    $e(str_ends_with($lastRequest()['url'], '/v1/licenses/activate') && $lastRequest()['body']['licenseKey'] === $key && $entitlements->active(), 'Expired token not renewed by activation');

    $appUrl = $_SERVER['APP_URL'] ?? null;
    $_SERVER['APP_URL'] = 'https://copy-of-the-shop.example';
    $copyId = (string) $installation->get();
    $entitlements->reset();
    $e($copyId !== $shopId && !$entitlements->active() && $license->status()['state'] === LicenseService::STATE_MOVED && $license->checkInDue(3900), 'License kept working on another domain');
    $replies[] = [409, ['error' => ['code' => 'shop_limit_reached', 'message' => 'x']]];
    $e($license->checkIn() === LicenseService::STATE_SHOP_LIMIT && $lastRequest()['body']['instanceId'] === $copyId
        && str_ends_with($lastRequest()['url'], '/v1/licenses/activate') && !$entitlements->active(), 'Copied shop not counted against the shop limit');
    $replies[] = [200, $body($t->licenseToken($copyId, Feature::ALL), $premium)];
    $e($license->checkIn() === LicenseService::STATE_ACTIVE && $entitlements->active() && $license->status()['instanceId'] === $copyId
        && (string) $store->load()['instance_id'] === $copyId, 'Shop on a new domain not connected as a new shop');
    $_SERVER['APP_URL'] = $appUrl;
    $entitlements->reset();
    $e(!$entitlements->active() && $license->status()['state'] === LicenseService::STATE_MOVED, 'Original domain accepted a token bound to the copy');
    $replies[] = [200, $body($token(), $premium)];
    $license->checkIn();
    $e($entitlements->active() && $lastRequest()['body']['instanceId'] === $shopId, 'Original domain not reconnected');
    $changedBefore = $t->auditCount('license.status_changed');

    $replies[] = [403, ['error' => ['code' => 'license_inactive', 'message' => 'x']]];
    $e($license->checkIn() === LicenseService::STATE_INACTIVE && !$entitlements->active() && $license->accessToken() === null, 'Lapsed license still active');
    $e($t->auditCount('license.status_changed') === $changedBefore + 1, 'Status change not audited');
    $e($threat->check([$sha])['status'] === CloudThreatClient::STATUS_UNLICENSED, 'Threat check ran without a license');
    $replies[] = [200, $body($token(), $premium)];
    $e($license->checkIn() === LicenseService::STATE_ACTIVE && str_ends_with($lastRequest()['url'], '/v1/licenses/activate'), 'Renewed subscription not picked up');

    $replies[] = [401, []];
    $e($license->checkIn() === LicenseService::STATE_ACTIVE && $entitlements->active(), 'An empty 401 from a proxy disconnected the shop');
    $replies[] = [401, ['error' => ['code' => 'invalid_token', 'message' => 'x']]];
    $e($license->checkIn() === LicenseService::STATE_DISCONNECTED && !$entitlements->active(), 'Disconnected shop still active');
    $before = \count($requests);
    $e($license->checkIn() === LicenseService::STATE_DISCONNECTED && \count($requests) === $before, 'Disconnected shop reconnected itself');
    $replies[] = [200, $body($token(), $premium)];
    $e($license->checkIn(true) === LicenseService::STATE_ACTIVE, 'Reconnect failed');

    $replies[] = [403, ['error' => ['code' => 'license_key_replaced', 'message' => 'x']]];
    $e($license->checkIn() === LicenseService::STATE_REPLACED, 'Replaced key not reported');
    $before = \count($requests);
    $license->checkIn();
    $e(\count($requests) === $before, 'Replaced key retried');

    $replies[] = [200, $body($token(), $premium)];
    $license->checkIn(true);
    $newKey = 'S25-SW-ZZZZZZ-YYYYYY-XXXXXX-WWWWWW';
    $replies[] = [200, $body($token(), $premium)];
    $replies[] = [204, []];
    $replacedBefore = $t->auditCount('license.replaced');
    $e($license->requiresReauthentication() && $license->activate($newKey, 'tester')['ok'], 'Replacing the license failed');
    $e($lastRequest()['body']['licenseKey'] === $key && str_ends_with($lastRequest()['url'], '/v1/licenses/deactivate') && $lastRequest()['body']['instanceId'] === $shopId && $lastRequest()['body']['product'] === 'guard25-shopware', 'Old key not released after replacing');
    $e($cipher->decrypt((string) $store->load()['license_key']) === $newKey && $t->auditCount('license.replaced') === $replacedBefore + 1, 'Replacement not stored or audited');

    $replies[] = [503, []];
    $failed = $license->deactivate('tester');
    $e(!$failed['ok'] && $failed['error'] === 'unavailable' && $store->load() !== null && $entitlements->active(), 'License removed locally although the release failed');
    $replies[] = [204, []];
    $deactivatedBefore = $t->auditCount('license.deactivated');
    $license->deactivate('tester');
    $e(str_ends_with($lastRequest()['url'], '/v1/licenses/deactivate') && $lastRequest()['body']['licenseKey'] === $newKey && $store->load() === null
        && !$entitlements->active() && $t->auditCount('license.deactivated') === $deactivatedBefore + 1, 'Disconnect not sent, not cleared or not audited');
    $t->license();
    $replies[] = [503, []];
    $e($license->deactivate('tester', 'CLI', true)['ok'] && $store->load() === null, 'Forced local removal failed');

    $store->save(['license_key' => $cipher->encrypt($key), 'key_hint' => 'S25-SW-ABCDEF-******-******-******', 'instance_id' => $shopId, 'status' => 'active', 'token' => $token()]);
    $changedBefore = $t->auditCount('license.status_changed');
    $racing = new class ($http) implements Symfony\Contracts\HttpClient\HttpClientInterface {
        public ?Closure $before = null;

        public function __construct(private readonly Symfony\Contracts\HttpClient\HttpClientInterface $inner)
        {
        }

        public function request(string $method, string $url, array $options = []): Symfony\Contracts\HttpClient\ResponseInterface
        {
            if ($this->before !== null) {
                ($this->before)();
            }

            return $this->inner->request($method, $url, $options);
        }

        public function stream($responses, ?float $timeout = null): Symfony\Contracts\HttpClient\ResponseStreamInterface
        {
            return $this->inner->stream($responses, $timeout);
        }

        public function withOptions(array $options): static
        {
            return $this;
        }
    };
    $racing->before = static fn () => $store->clear();
    $racingLicense = new LicenseService($store, new BackendClient($racing, $settings), $settings, $cipher, $entitlements, new TelemetryCollector($db), $installation, $db, $logger, '6.7.16.2');
    $replies[] = [403, ['error' => ['code' => 'license_inactive']]];
    $racingLicense->checkIn();
    $e($store->load() === null && $t->auditCount('license.status_changed') === $changedBefore, 'Check-in resurrected a license disconnected during the request');

    $policy = new Solu1Guard25\Notification\AlertPolicy(
        new Solu1Guard25\Notification\NotificationService($db, new Solu1Guard25\Notification\NotificationSettings($t->config),
            new Solu1Guard25\Notification\RecipientResolver($db, new Solu1Guard25\Notification\NotificationSettings($t->config)), $t->config, 'test'),
        $t->config, $db, $entitlements);
    foreach (['license.deactivated', 'license.replaced'] as $event) {
        $alert = $policy->map(new Solu1Guard25\Audit\SecurityEventRecorded($event, 'warning', ['target' => 'S25-SW-ABCDEF-******-******-******', 'actor' => 'tester', 'source' => 'Administration'], random_int(1, \PHP_INT_MAX)));
        $e($alert !== null && $alert->severity === 'high' && ($alert->facts['Performed By'] ?? '') === 'tester', 'No owner alert for ' . $event);
    }

    $planCatalog = new Solu1Guard25\License\PlanCatalog($backend, new Symfony\Component\Cache\Adapter\ArrayAdapter());
    $replies = [];
    $replies[] = [200, ['version' => '2026-12-27.11', 'shopsPerLicense' => 1, 'products' => [
        ['id' => 'guard25-wordpress', 'plans' => [['id' => 'other', 'name' => 'Other', 'features' => ['uptime_monitoring']]]],
        ['id' => 'guard25-shopware', 'plans' => [
            ['id' => 'enterprise', 'name' => 'Enterprise', 'price' => ['amount' => 24000, 'currency' => 'EUR', 'interval' => 'year'],
                'features' => ['firewall', 'two_factor', 'teleport', 7, 'two_factor'], 'recommended' => true],
        ]],
    ], 'features' => [
        ['id' => 'two_factor', 'name' => ['en' => "Two-factor\nlogin", 'de' => 'Zwei-Faktor-Anmeldung']],
        ['id' => 'teleport', 'name' => ['en' => 'Teleport', 'de' => 'Teleport']],
        'junk',
    ]]];
    $catalog = $planCatalog->get();
    $e(str_ends_with($lastRequest()['url'], '/v1/catalog'), 'Plan features not read from the public catalog');
    $e($catalog === ['available' => true, 'features' => [
        ['id' => 'two_factor', 'name' => ['en' => 'Two-factor login', 'de' => 'Zwei-Faktor-Anmeldung']],
        ['id' => 'firewall', 'name' => ['en' => '', 'de' => '']],
    ]], 'Plan features not normalized: ' . json_encode($catalog));
    $e(!str_contains((string) json_encode($catalog), 'price') && !str_contains((string) json_encode($catalog), 'Enterprise'), 'Plan names or prices reach the plugin');
    $requestCount = \count($requests);
    $e($planCatalog->get() === $catalog && \count($requests) === $requestCount, 'Plan catalog not cached');
    $replies[] = [503, []];
    $missing = (new Solu1Guard25\License\PlanCatalog($backend, new Symfony\Component\Cache\Adapter\ArrayAdapter()))->get();
    $e($missing === ['available' => false, 'features' => []], 'Unreachable plan catalog not reported as unavailable');

    $_SERVER[LicenseSettings::PUBLIC_KEY_ENV] = '';
    $e($license->status()['state'] === LicenseService::STATE_NOT_CONFIGURED && $license->activate($key)['error'] === LicenseService::STATE_NOT_CONFIGURED, 'Missing backend configuration not reported');
    $_SERVER[LicenseSettings::PUBLIC_KEY_ENV] = $public;

    $appEnv = $_SERVER['APP_ENV'] ?? null;
    $_SERVER['APP_ENV'] = 'prod';
    $e(!$settings->overridesAllowed() && $settings->publicKey() === LicenseSettings::DEFAULT_PUBLIC_KEY && $settings->apiUrl() === LicenseSettings::DEFAULT_API_URL, 'License service override honoured outside dev');
    $t->license();
    $entitlements->reset();
    $e(!$entitlements->active(), 'Token signed with an overridden key accepted outside dev');
    $_SERVER['APP_ENV'] = 'dev';
    $e($settings->overridesAllowed() && $settings->publicKey() === $public, 'License service override ignored in dev');
    $_SERVER['APP_ENV'] = $appEnv;
}, 'License checks passed (rolled back)');
