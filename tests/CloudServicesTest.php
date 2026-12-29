<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Doctrine\DBAL\ArrayParameterType;
use Psr\Log\NullLogger;
use Solu1Guard25\Audit\SecurityLogger;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Cloud\CloudStatus;
use Solu1Guard25\Cloud\CloudSync;
use Solu1Guard25\Cloud\DetectionRules;
use Solu1Guard25\Cloud\IpReputationSync;
use Solu1Guard25\Cloud\MonitorUrl;
use Solu1Guard25\Cloud\OffsiteLogForwarder;
use Solu1Guard25\Cloud\OffsiteLogPolicy;
use Solu1Guard25\Cloud\ReportSnapshot;
use Solu1Guard25\Firewall\IpReputationStore;
use Solu1Guard25\Firewall\ProbePatterns;
use Solu1Guard25\License\BackendClient;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\License\LicenseKeyCipher;
use Solu1Guard25\License\LicenseRouteGuard;
use Solu1Guard25\License\LicenseService;
use Solu1Guard25\License\LicenseSettings;
use Solu1Guard25\License\LicenseStore;
use Solu1Guard25\License\TelemetryCollector;
use Solu1Guard25\Migration\Migration1766700000OffsiteLogState;
use Solu1Guard25\Monitoring\SecurityState;
use Solu1Guard25\Notification\NotificationSettings;
use Solu1Guard25\Notification\RecipientResolver;
use Solu1Guard25\Scanner\ScanSettings;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Password\PwnedPasswords;
use Solu1Guard25\Scanner\AdvisoryChecker;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    $container = $t->kernel->getContainer();
    $basic = ['ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan'];
    $pro = [...$basic, 'two_factor', 'security_scan', 'firewall', 'email_alerts', 'vulnerability_alerts', 'security_reports'];

    $requests = [];
    $handler = static fn (string $path, array $body): array => [503, ['error' => ['code' => 'unavailable', 'message' => 'x']]];
    $http = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, &$handler): MockResponse {
        $path = (string) parse_url($url, PHP_URL_PATH);
        $raw = (string) ($options['body'] ?? '');
        $body = json_decode($raw === '' ? '{}' : $raw, true);
        $requests[] = ['path' => $path, 'body' => is_array($body) ? $body : [], 'raw' => $raw,
            'auth' => implode(' ', array_filter($options['headers'] ?? [], static fn ($h) => str_starts_with((string) $h, 'Authorization')))];
        [$status, $payload] = $handler($path, is_array($body) ? $body : []);

        return new MockResponse($status === 204 ? '' : (string) json_encode($payload), ['http_code' => $status]);
    });
    $calls = static function (string $path) use (&$requests): array {
        return array_values(array_filter($requests, static fn (array $request): bool => $request['path'] === $path));
    };
    $installation = $t->installationId();
    $settings = new LicenseSettings();
    $store = new LicenseStore($db);
    $entitlements = new Entitlements($store, $settings, $installation);
    $backend = new BackendClient($http, $settings);
    $logger = new SecurityLogger($db, new NullLogger(), $container->get('event_dispatcher'));
    $license = new LicenseService($store, $backend, $settings, new LicenseKeyCipher((string) $container->getParameter('kernel.secret')), $entitlements,
        new TelemetryCollector($db), $installation, $db, $logger, '6.7.16.2', new MonitorUrl($db),
        new RecipientResolver($db, new NotificationSettings($container->get(SystemConfigService::class))));
    $cloud = new CloudClient($backend, $license);
    $state = new SecurityState($db);
    $plan = static function (?array $features, string $name = 'enterprise') use ($t, $entitlements): void {
        $t->license($features, $name);
        $entitlements->reset();
    };

    $handler = static fn (string $path): array => [200, ['ok' => true]];
    $result = $cloud->call('/v1/services/status');
    $e($result['outcome'] === CloudClient::OK && str_contains($requests[0]['auth'], 'Bearer v1.') && $requests[0]['raw'] === '{}', 'Licensed call wrong: ' . json_encode($requests[0]));
    $requests = [];
    $handler = static fn (string $path): array => $path === '/v1/licenses/check-in' ? [503, []] : [401, ['error' => ['code' => 'invalid_token', 'message' => 'x']]];
    $e($cloud->call('/v1/rules')['outcome'] === CloudClient::UNLICENSED && count($calls('/v1/rules')) === 2 && count($calls('/v1/licenses/check-in')) === 1, 'Rejected token not refreshed once');
    $requests = [];
    $handler = static fn (string $path): array => [403, ['error' => ['code' => 'feature_not_in_plan', 'message' => 'x']]];
    $e($cloud->call('/v1/rules')['outcome'] === CloudClient::NOT_IN_PLAN && count($requests) === 1, 'Plan refusal retried');
    $handler = static fn (string $path): array => [429, ['error' => ['code' => 'rate_limited', 'message' => 'x']]];
    $e($cloud->call('/v1/rules')['outcome'] === CloudClient::RATE_LIMITED, 'Rate limit not reported');
    $plan(null);
    $requests = [];
    $e($cloud->call('/v1/rules')['outcome'] === CloudClient::UNLICENSED && $calls('/v1/rules') === [], 'Call sent without a license');
    $plan(Feature::ALL);

    $requests = [];
    $handler = static function (string $path, array $body): array {
        $hash = strtoupper(sha1('Password123!'));

        return [200, ['prefix' => $body['prefix'], 'suffixes' => substr($hash, 5) . ":251682\r\n" . str_repeat('A', 35) . ':0']];
    };
    $pwned = new PwnedPasswords($cloud, new NullLogger());
    $e($pwned->breachCount('Password123!') === 251682, 'Leaked password not found');
    $sent = $calls('/v1/passwords/range')[0]['body'];
    $e(array_keys($sent) === ['prefix'] && $sent['prefix'] === substr(strtoupper(sha1('Password123!')), 0, 5), 'More than the hash prefix sent: ' . json_encode($sent));
    $e($pwned->breachCount('Sg-' . bin2hex(random_bytes(8))) === 0, 'Unknown password reported as leaked');
    $handler = static fn (): array => [503, []];
    $e($pwned->breachCount('Password123!') === null, 'Unreachable service not reported as unknown');
    $requests = [];
    $handler = static fn (string $path): array => [401, ['error' => ['code' => 'invalid_token', 'message' => 'x']]];
    $e($pwned->breachCount('Password123!') === null && $calls('/v1/licenses/check-in') === [] && \count($calls('/v1/passwords/range')) === 1, 'Leaked-password check refreshed the license inline');

    $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => DetectionRules::STATE_KEY]);
    $rules = new DetectionRules($cloud, $state, $settings, $installation, new ArrayAdapter());
    $probes = new ProbePatterns($rules);
    $e($rules->probes() === null && $probes->match('/.env', '') === null, 'Rules active without a bundle');
    $e($rules->refreshDue(), 'Missing bundle not due');
    $valid = $t->signRules();
    $handler = static fn (string $path): array => $path === '/v1/rules' ? [200, $valid] : [503, []];
    $e($rules->refresh() && $rules->probes() !== null && $rules->version() === 'test' && !$rules->refreshDue(), 'Valid bundle rejected');
    $stored = $state->get(DetectionRules::STATE_KEY);
    $e(($stored['bundle'] ?? null) === $valid['bundle'] && ($stored['signature'] ?? null) === $valid['signature'], 'Raw signed bundle not stored');
    $e($probes->match('/.env', 'Mozilla/5.0') === 'secret_files' && $probes->match('/wp-login.php', '') === 'wordpress'
        && $probes->match('/', 'sqlmap/1.7') === 'attack_tool' && $probes->match('/account/login', 'Mozilla/5.0') === null, 'Probe rules wrong');

    $tampered = $valid;
    $tampered['bundle'] = rtrim(strtr(base64_encode((string) json_encode(['v' => 1, 'version' => 'evil', 'sid' => (string) $installation->get(), 'iat' => time(),
        'exp' => time() + 86400, 'malware' => null, 'probes' => ['paths' => ['all' => '#.#'], 'userAgents' => null]])), '+/', '-_'), '=');
    $foreignKey = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
    foreach ([
        'forged signature' => $t->signRules(secretKey: $foreignKey),
        'tampered bundle' => $tampered,
        'another shop' => $t->signRules(instanceId: 'otherShop-000000000000'),
        'expired' => $t->signRules(exp: time() - 5),
        'garbage' => ['bundle' => 'x', 'signature' => 'y'],
    ] as $label => $bundle) {
        $handler = static fn (string $path): array => $path === '/v1/rules' ? [200, $bundle] : [503, []];
        $e(!$rules->refresh() && ($state->get(DetectionRules::STATE_KEY)['bundle'] ?? null) === $valid['bundle'] && $rules->version() === 'test', 'Bundle accepted: ' . $label);
    }
    $state->set(DetectionRules::STATE_KEY, $t->signRules(instanceId: 'otherShop-000000000000') + ['fetchedAt' => time()]);
    $copied = new DetectionRules($cloud, $state, $settings, $installation, new ArrayAdapter());
    $e($copied->probes() === null && $copied->version() === null, 'Stored bundle of another shop used');
    $state->set(DetectionRules::STATE_KEY, $t->signRules(exp: time() - 5) + ['fetchedAt' => time()]);
    $e((new DetectionRules($cloud, $state, $settings, $installation, new ArrayAdapter()))->probes() === null, 'Expired stored bundle used');
    $state->set(DetectionRules::STATE_KEY, $t->signRules(['probes' => ['paths' => ['bad' => '/(/'], 'userAgents' => '/(/']]) + ['fetchedAt' => time()]);
    $e((new DetectionRules($cloud, $state, $settings, $installation, new ArrayAdapter()))->probes() === null, 'Invalid pattern accepted');
    $state->set(DetectionRules::STATE_KEY, $t->signRules(['malware' => ['rules' => [['id' => 'php_eval_input', 'severity' => 'critical', 'applies' => 'php', 'name' => 'x', 'pattern' => '/eval/']], 'dangerousFunctions' => []]]) + ['fetchedAt' => time()]);
    $withMalware = new DetectionRules($cloud, $state, $settings, $installation, new ArrayAdapter());
    $e($withMalware->probes() !== null && (new ProbePatterns($withMalware))->match('/.env', '') === 'secret_files', 'Probe rules lost when the bundle still carries malware rules');

    $lock = tempnam(sys_get_temp_dir(), 's25lock');
    file_put_contents($lock, json_encode(['packages' => [['name' => 'shopware/core', 'version' => 'v6.7.0.0'], ['name' => 'acme/tool', 'version' => 'dev-main'],
        ['name' => 'symfony/http-kernel', 'version' => 'v7.0.1']], 'packages-dev' => []]));
    $advisories = new AdvisoryChecker($cloud, $state, new NullLogger(), sys_get_temp_dir());
    $installed = $advisories->installedPackages($lock);
    unlink($lock);
    $e($installed === ['shopware/core' => '6.7.0.0', 'symfony/http-kernel' => '7.0.1'], 'Installed packages wrong: ' . json_encode($installed));
    $requests = [];
    $handler = static fn (string $path): array => [200, ['checkedAt' => gmdate('c'), 'affected' => [
        ['package' => 'shopware/core', 'version' => '6.7.0.0', 'advisoryId' => 'PKSA-1', 'title' => 'XSS', 'cve' => 'CVE-2026-1', 'link' => 'https://example.test/a', 'severity' => 'high', 'affectedVersions' => '<6.7.1'],
        ['package' => 'other/package', 'version' => '1.0.0', 'advisoryId' => 'PKSA-2', 'title' => 'x', 'cve' => null, 'link' => 'javascript:alert(1)', 'severity' => 'bogus'],
    ]]];
    $affected = $advisories->findAffected($installed);
    $e(count($affected) === 1 && $affected[0]['id'] === 'PKSA-1' && $affected[0]['severity'] === 'high', 'Advisories not parsed: ' . json_encode($affected));
    $e($calls('/v1/vulnerabilities/check')[0]['body']['packages'] === [['name' => 'shopware/core', 'version' => '6.7.0.0'], ['name' => 'symfony/http-kernel', 'version' => '7.0.1']], 'Package list wrong');
    $handler = static fn (): array => [403, ['error' => ['code' => 'feature_not_in_plan', 'message' => 'x']]];
    $thrown = null;
    try {
        $advisories->findAffected($installed);
    } catch (RuntimeException $exception) {
        $thrown = $exception->getMessage();
    }
    $e($thrown === 'Vulnerability alerts are not in your plan', 'Plan refusal not reported: ' . var_export($thrown, true));

    $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key IN (:keys)', ['keys' => [OffsiteLogForwarder::STATE_KEY, OffsiteLogForwarder::GENERATION_KEY]], ['keys' => ArrayParameterType::STRING]);
    $db->executeStatement('UPDATE s25_guard25_audit SET offsite_state = :sent WHERE offsite_state = :pending', ['sent' => OffsiteLogForwarder::SENT, 'pending' => OffsiteLogForwarder::PENDING]);
    $insert = static function (string $event, array $context = ['actor' => 'tester'], int $offsite = OffsiteLogForwarder::PENDING) use ($db): int {
        $db->insert('s25_guard25_audit', ['event' => $event, 'occurred_at' => gmdate('Y-m-d H:i:s.000'), 'context' => json_encode($context), 'offsite_state' => $offsite]);

        return (int) $db->lastInsertId();
    };
    $offsite = static function (int $id) use ($db): array {
        $row = $db->fetchAssociative('SELECT `offsite_state`, `offsite_error` FROM `s25_guard25_audit` WHERE `id` = :id', ['id' => $id]);

        return $row === false ? [] : ['offsite_state' => (int) $row['offsite_state'], 'offsite_error' => $row['offsite_error']];
    };
    $sentIds = static fn (): array => array_column(array_merge([], ...array_map(static fn (array $request): array => $request['body']['events'], $calls('/v1/activity'))), 'id');
    $reject = [];
    $v2 = static function (string $path, array $body) use (&$reject): array {
        if ($path !== '/v1/activity') {
            return [503, []];
        }
        $ids = array_column($body['events'], 'id');
        $received = array_values(array_diff($ids, array_keys($reject)));

        return [200, ['accepted' => count($received), 'lastId' => max($ids), 'received' => $received,
            'rejected' => array_values(array_map(static fn (int $id): array => ['id' => $id, 'reason' => $reject[$id]], array_values(array_intersect(array_keys($reject), $ids))))]];
    };
    $policy = new OffsiteLogPolicy($entitlements, $container->get(SystemConfigService::class));
    $forwarder = new OffsiteLogForwarder($cloud, $entitlements, $state, $db, $policy, $logger);
    $eligibleLogger = new SecurityLogger($db, new NullLogger(), null, $entitlements, $policy);

    $eligibleLogger->info('x', ['event' => 'test.offsite_eligible', 'actor' => 'tester']);
    $eligible = (int) $db->fetchOne("SELECT MAX(`id`) FROM `s25_guard25_audit` WHERE `event` = 'test.offsite_eligible'");
    $logger->info('x', ['event' => 'test.offsite_untracked', 'actor' => 'tester']);
    $untracked = (int) $db->fetchOne("SELECT MAX(`id`) FROM `s25_guard25_audit` WHERE `event` = 'test.offsite_untracked'");
    $e((int) ($offsite($eligible)['offsite_state'] ?? -1) === OffsiteLogForwarder::PENDING && (int) ($offsite($untracked)['offsite_state'] ?? -1) === OffsiteLogForwarder::NOT_QUEUED, 'Pending flag not set at write time');
    $recent = $insert('test.offsite_recent', ['actor' => 'tester', 'client_ip' => '203.0.113.9', 'Bad Key' => 'x']);
    $requests = [];
    $handler = $v2;
    $e($forwarder->forward() === 2, 'Pending rows not forwarded');
    $sentEvents = array_merge(...array_map(static fn (array $request): array => $request['body']['events'], $calls('/v1/activity')));
    $mine = array_values(array_filter($sentEvents, static fn (array $event): bool => $event['id'] === $recent))[0] ?? null;
    $log = $calls('/v1/activity')[0]['body']['log'] ?? null;
    $e(array_column($sentEvents, 'id') === [$eligible, $recent], 'Rows not queued were sent: ' . json_encode(array_column($sentEvents, 'id')));
    $e(is_string($log) && preg_match('/^[a-f0-9]{32}$/', $log) === 1 && $log === $forwarder->generation(), 'Log generation missing: ' . var_export($log, true));
    $e($mine !== null && $mine['event'] === 'test.offsite_recent' && $mine['context'] === ['actor' => 'tester', 'client_ip' => '203.0.113.9']
        && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/', $mine['occurredAt']) === 1, 'Event payload wrong: ' . json_encode($mine));
    $e((int) $offsite($recent)['offsite_state'] === OffsiteLogForwarder::SENT && is_int($forwarder->stateValue()['lastSyncAt'] ?? null), 'Confirmed row not marked sent');
    $requests = [];
    $e($forwarder->forward() === 0 && $calls('/v1/activity') === [], 'Already forwarded rows sent again');

    $good1 = $insert('test.offsite_good');
    $bad = $insert('test.offsite_bad');
    $good2 = $insert('test.offsite_good');
    $reject = [$bad => 'invalid_event'];
    $failedBefore = $forwarder->failedCount();
    $rejectedAudits = $t->auditCount('cloud.offsite_log_rejected');
    $requests = [];
    $e($forwarder->forward() === 2 && $sentIds() === [$good1, $bad, $good2], 'Rows around a rejected row not sent');
    $e((int) $offsite($good1)['offsite_state'] === OffsiteLogForwarder::SENT && (int) $offsite($good2)['offsite_state'] === OffsiteLogForwarder::SENT, 'Good rows not marked sent');
    $e($offsite($bad) === ['offsite_state' => OffsiteLogForwarder::FAILED, 'offsite_error' => 'invalid_event'], 'Rejected row not kept as failed: ' . json_encode($offsite($bad)));
    $e($forwarder->failedCount() === $failedBefore + 1, 'Failed count not visible');
    $audit = json_decode((string) $db->fetchOne("SELECT `context` FROM `s25_guard25_audit` WHERE `event` = 'cloud.offsite_log_rejected' ORDER BY `id` DESC LIMIT 1"), true);
    $e($t->auditCount('cloud.offsite_log_rejected') === $rejectedAudits + 1 && ($audit['count'] ?? null) === '1' && ($audit['result'] ?? null) === 'invalid_event', 'Rejection not audited: ' . json_encode($audit));
    $reject = [];
    $later = $insert('test.offsite_later');
    $requests = [];
    $e($forwarder->forward() === 1 && $sentIds() === [$later] && (int) $offsite($bad)['offsite_state'] === OffsiteLogForwarder::FAILED, 'Failed row retried or later rows blocked: ' . json_encode($sentIds()));

    $silent = $insert('test.offsite_silent');
    $handler = static function (string $path, array $body) use ($silent): array {
        $ids = array_values(array_diff(array_column($body['events'], 'id'), [$silent]));

        return [200, ['accepted' => count($ids), 'lastId' => max(array_column($body['events'], 'id')), 'received' => $ids, 'rejected' => []]];
    };
    $afterSilent = $insert('test.offsite_after_silent');
    $e($forwarder->forward() === 1 && (int) $offsite($silent)['offsite_state'] === OffsiteLogForwarder::PENDING && (int) $offsite($afterSilent)['offsite_state'] === OffsiteLogForwarder::SENT,
        'Unacknowledged row not kept pending');
    $handler = $v2;
    $requests = [];
    $e($forwarder->forward() === 1 && $sentIds() === [$silent], 'Unacknowledged row not retried');

    $late = $insert('test.offsite_late');
    $lateRow = $db->fetchAssociative('SELECT * FROM s25_guard25_audit WHERE id = :id', ['id' => $late]);
    $db->delete('s25_guard25_audit', ['id' => $late]);
    $higher = $insert('test.offsite_higher');
    $e($forwarder->forward() === 1 && (int) $offsite($higher)['offsite_state'] === OffsiteLogForwarder::SENT, 'Higher row not sent');
    $state->set(OffsiteLogForwarder::STATE_KEY, ['lastAttemptAt' => time() - 7200] + $forwarder->stateValue());
    $db->insert('s25_guard25_audit', $lateRow);
    $requests = [];
    $e($forwarder->forward() === 1 && $sentIds() === [$late] && (int) $offsite($late)['offsite_state'] === OffsiteLogForwarder::SENT, 'Late commit with a lower id not forwarded');

    $dup = $insert('test.offsite_duplicate');
    $handler = static fn (): array => [502, []];
    $forwarded = (int) ($forwarder->stateValue()['forwarded'] ?? 0);
    $e($forwarder->forward() === 0 && (int) $offsite($dup)['offsite_state'] === OffsiteLogForwarder::PENDING && $forwarder->stateValue()['lastError'] === CloudClient::ERROR, 'Row not kept pending on a server error');
    $handler = static fn (string $path, array $body): array => [200, ['accepted' => 0, 'lastId' => $dup, 'received' => [$dup, $dup, $late, $good1, 999999999], 'rejected' => [['id' => $late, 'reason' => 'duplicate']]]];
    $e($forwarder->forward() === 1 && (int) $offsite($dup)['offsite_state'] === OffsiteLogForwarder::SENT && (int) $offsite($late)['offsite_state'] === OffsiteLogForwarder::SENT
        && (int) $forwarder->stateValue()['forwarded'] === $forwarded + 1, 'Duplicate reply not idempotent');
    $handler = $v2;
    $requests = [];
    $e($forwarder->forward() === 0 && $calls('/v1/activity') === [], 'Duplicate reply sent rows again');

    $split = array_map(static fn (int $i): int => $insert('test.offsite_split'), range(1, 5));
    $huge = $split[4];
    $requests = [];
    $handler = static function (string $path, array $body) use ($v2, $huge): array {
        $ids = array_column($body['events'], 'id');

        return count($ids) > 2 || in_array($huge, $ids, true) ? [413, []] : $v2($path, $body);
    };
    $sizes = static fn (): array => array_map(static fn (array $request): int => count($request['body']['events']), $calls('/v1/activity'));
    $e($forwarder->forward() === 4 && $sizes()[0] === 5 && max(array_slice($sizes(), 1)) <= 3, '413 not split: ' . json_encode($sizes()));
    $e(array_map(static fn (int $id): int => (int) $offsite($id)['offsite_state'], array_slice($split, 0, 4)) === array_fill(0, 4, OffsiteLogForwarder::SENT)
        && $offsite($huge) === ['offsite_state' => OffsiteLogForwarder::FAILED, 'offsite_error' => OffsiteLogForwarder::TOO_LARGE], 'Split rows not stored: ' . json_encode($offsite($huge)));

    $old = $insert('test.offsite_old_backend');
    $handler = static fn (string $path, array $body): array => [200, ['accepted' => count($body['events']), 'lastId' => max(array_column($body['events'], 'id')) - 1]];
    $e($forwarder->forward() === 0 && (int) $offsite($old)['offsite_state'] === OffsiteLogForwarder::PENDING, 'Old backend receipt below the batch accepted');
    $handler = static fn (string $path, array $body): array => [200, ['accepted' => count($body['events']), 'lastId' => max(array_column($body['events'], 'id'))]];
    $e($forwarder->forward() === 1 && (int) $offsite($old)['offsite_state'] === OffsiteLogForwarder::SENT, 'Old backend receipt not used');
    $handler = $v2;

    $wide = array_combine(array_map(static fn (int $i): string => 'k' . $i, range(1, 32)), array_fill(0, 32, str_repeat('x', 2000)));
    $large = array_map(static fn (int $i): int => $insert('test.offsite_large', $wide), range(1, 10));
    $requests = [];
    $e($forwarder->forward() === 10 && (int) $offsite(end($large))['offsite_state'] === OffsiteLogForwarder::SENT, 'Large rows not forwarded');
    $e(count($calls('/v1/activity')) >= 2 && max(array_map(static fn (array $request): int => strlen($request['raw']), $calls('/v1/activity'))) < 600000, 'Large rows not split by size');

    $beforeOff = $insert('test.offsite_before_off');
    $t->set('offsiteLogEnabled', false);
    $switchOff = (int) $db->fetchOne("SELECT MAX(`id`) FROM `s25_guard25_audit` WHERE `event` = 'configuration.changed' AND JSON_UNQUOTE(JSON_EXTRACT(`context`, '$.setting')) = :setting", ['setting' => OffsiteLogForwarder::SETTING]);
    $eligibleLogger->info('x', ['event' => 'test.offsite_disabled', 'actor' => 'tester']);
    $disabled = (int) $db->fetchOne("SELECT MAX(`id`) FROM `s25_guard25_audit` WHERE `event` = 'test.offsite_disabled'");
    $requests = [];
    $e(!$forwarder->enabled() && $switchOff > $beforeOff && $forwarder->due(0) && (int) $offsite($switchOff)['offsite_state'] === OffsiteLogForwarder::PENDING
        && (int) $offsite($disabled)['offsite_state'] === OffsiteLogForwarder::NOT_QUEUED, 'Final flush after the switch-off not pending');
    $forwarder->forward();
    $flushed = $sentIds();
    $e(in_array($beforeOff, $flushed, true) && in_array($switchOff, $flushed, true) && !in_array($disabled, $flushed, true), 'Switch-off not flushed or later events sent: ' . json_encode($flushed));
    $requests = [];
    $e($forwarder->forward() === 0 && !$forwarder->due(0) && $calls('/v1/activity') === [], 'Off-site log sent after the final flush');
    $t->set('offsiteLogEnabled', true);
    $e($forwarder->enabled(), 'Off-site log setting not read');

    $generation = $forwarder->generation();
    $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => OffsiteLogForwarder::GENERATION_KEY]);
    $insert('test.offsite_new_generation');
    $requests = [];
    $forwarder->forward();
    $newLog = $calls('/v1/activity')[0]['body']['log'] ?? null;
    $e(is_string($newLog) && $newLog !== $generation && preg_match('/^[a-f0-9]{32}$/', $newLog) === 1 && $forwarder->generation() === $newLog, 'No new log generation after the state was cleared');

    $savedState = $forwarder->stateValue();
    $legacy = array_map(static fn (int $i): int => $insert('test.offsite_legacy', ['actor' => 'tester'], OffsiteLogForwarder::NOT_QUEUED), range(1, 5));
    [$sentBefore, $gapRow, $cursorRow, $flushRow, $afterFlush] = $legacy;
    $backfill = new ReflectionMethod(Migration1766700000OffsiteLogState::class, 'queueUnsent');
    $state->set(OffsiteLogForwarder::STATE_KEY, ['cursor' => $cursorRow, 'gaps' => [$gapRow => time()], 'flushUntil' => $flushRow]);
    $backfill->invoke(new Migration1766700000OffsiteLogState(), $db);
    $e(array_map(static fn (int $id): int => (int) $offsite($id)['offsite_state'], $legacy) === [0, 1, 0, 1, 0], 'Legacy cursor, gaps and final flush not queued on upgrade');
    $db->executeStatement('UPDATE s25_guard25_audit SET offsite_state = :none WHERE id IN (:ids)', ['none' => OffsiteLogForwarder::NOT_QUEUED, 'ids' => $legacy], ['ids' => ArrayParameterType::INTEGER]);
    $state->set(OffsiteLogForwarder::STATE_KEY, ['cursor' => $sentBefore]);
    $backfill->invoke(new Migration1766700000OffsiteLogState(), $db);
    $e(array_map(static fn (int $id): int => (int) $offsite($id)['offsite_state'], $legacy) === [0, 1, 1, 1, 1], 'Rows after the legacy cursor not queued on upgrade');
    $db->executeStatement('UPDATE s25_guard25_audit SET offsite_state = :sent WHERE id IN (:ids)', ['sent' => OffsiteLogForwarder::SENT, 'ids' => $legacy], ['ids' => ArrayParameterType::INTEGER]);
    $state->set(OffsiteLogForwarder::STATE_KEY, $savedState);

    $plan($pro, 'pro');
    $proRow = $insert('test.offsite_pro');
    $eligibleLogger->info('x', ['event' => 'test.offsite_pro_logged', 'actor' => 'tester']);
    $requests = [];
    $e($forwarder->forward() === 0 && $requests === [] && !$forwarder->due(0) && $forwarder->failedCount() !== null, 'Off-site log sent without the feature');
    $e((int) $db->fetchOne("SELECT `offsite_state` FROM `s25_guard25_audit` WHERE `event` = 'test.offsite_pro_logged' ORDER BY `id` DESC LIMIT 1") === OffsiteLogForwarder::NOT_QUEUED, 'Row queued without the feature');
    $db->executeStatement('UPDATE s25_guard25_audit SET offsite_state = :sent WHERE id = :id', ['sent' => OffsiteLogForwarder::SENT, 'id' => $proRow]);
    $plan(Feature::ALL);

    $reputation = new IpReputationStore($db);
    $count = $reputation->replace(['203.0.113.0/24', '203.0.113.128/25', '198.51.100.7', '2001:db8::/48', '10.0.0.0/7', 'garbage', 42]);
    $e($count === 3 && $reputation->count() === 3, 'Ranges not merged or validated: ' . $count);
    foreach (['203.0.113.200' => true, '203.0.114.1' => false, '198.51.100.7' => true, '198.51.100.8' => false, '2001:db8:0:ffff::1' => true,
        '2001:db9::1' => false, '::ffff:203.0.113.5' => true, 'nonsense' => false] as $ip => $listed) {
        $e($reputation->isListed($ip) === $listed, 'Lookup wrong for ' . $ip);
    }
    $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => IpReputationSync::STATE_KEY]);
    $now = gmdate('Y-m-d H:i:s.000');
    foreach (['203.0.113.99' => 'probe', '10.0.0.1' => 'probe', '198.51.100.23' => 'brute_force', '2a00:1450:4001:82a::/64' => 'probe', 'fe80::/64' => 'probe'] as $ip => $reason) {
        $db->executeStatement('DELETE FROM s25_guard25_ip_ban WHERE ip = :ip', ['ip' => $ip]);
        $db->insert('s25_guard25_ip_ban', ['id' => random_bytes(16), 'ip' => $ip, 'reason' => $reason, 'area' => $reason === 'probe' ? 'probe' : 'storefront',
            'scope' => 'site', 'lockout_count' => 1, 'last_lockout_at' => $now, 'expires_at' => null, 'created_at' => $now]);
    }
    $db->executeStatement('UPDATE s25_guard25_license SET telemetry_consent = 0');
    $requests = [];
    $handler = static fn (string $path): array => $path === '/v1/ip-reputation' ? [200, ['version' => 'v1', 'generatedAt' => gmdate('c'), 'unchanged' => false, 'entries' => ['192.0.2.0/24', '2001:db8:abcd::/48']]] : [503, []];
    $sync = new IpReputationSync($cloud, $reputation, $entitlements, $state, $db);
    $e($sync->due() && $sync->sync() && $reputation->isListed('192.0.2.10') && !$reputation->isListed('203.0.113.200') && !$sync->due(), 'Feed not applied');
    $first = $calls('/v1/ip-reputation')[0]['body'];
    $firstReported = array_column($first['reports'], 'reason', 'ip');
    $e($first['version'] === null && ($firstReported['203.0.113.99'] ?? null) === 'probe' && !isset($firstReported['10.0.0.1']), 'Reports not sent without the usage-data consent: ' . json_encode($first));
    $e(($firstReported['2a00:1450:4001:82a::/64'] ?? null) === 'probe' && !isset($firstReported['fe80::/64']), 'IPv6 ban not reported as its network: ' . json_encode($first['reports']));
    $state->set(IpReputationSync::STATE_KEY, ['version' => 'v1', 'entries' => 2, 'syncedAt' => 0, 'reportedUntil' => '2000-01-01 00:00:00.000']);
    $requests = [];
    $handler = static fn (string $path): array => [200, ['version' => 'v1', 'generatedAt' => gmdate('c'), 'unchanged' => true, 'entries' => []]];
    $e($sync->sync() && $reputation->isListed('192.0.2.10'), 'Unchanged feed dropped');
    $second = $calls('/v1/ip-reputation')[0]['body'];
    $reported = array_column($second['reports'], 'reason', 'ip');
    $e($second['version'] === 'v1' && ($reported['203.0.113.99'] ?? null) === 'probe' && ($reported['198.51.100.23'] ?? null) === 'storefront_login'
        && !isset($reported['10.0.0.1']), 'Reports wrong: ' . json_encode($second));

    $listed = '2001:db8:abcd:' . dechex(random_int(1, 65535)) . '::' . dechex(random_int(1, 65535));
    $blockedBefore = $t->auditCount('firewall.reputation_blocked');
    $t->set('trustedNetworks', ' ');
    $t->set('twoFactorMode', 'disabled');
    [$s] = $t->login('nobody-' . bin2hex(random_bytes(3)), 'wrong', $listed);
    $e($s === 403, 'Listed address reached the Administration login: ' . $s);
    $e($t->auditCount('firewall.reputation_blocked') === $blockedBefore + 1, 'Reputation block not audited');
    [$s] = $t->login('nobody-' . bin2hex(random_bytes(3)), 'wrong', '2001:db8:beef::' . dechex(random_int(1, 65535)));
    $e($s !== 403, 'Unlisted address refused: ' . $s);
    $key = (string) $db->fetchOne("SELECT access_key FROM sales_channel WHERE type_id = UNHEX('8A243080F92E4C719546314B577CF82B') LIMIT 1");
    [$s] = $t->request('/store-api/account/login', ['email' => 'nobody@example.invalid', 'password' => 'wrong'], ip: $listed, headers: ['sw-access-key' => $key]);
    $e($s === 403, 'Listed address reached the customer login: ' . $s);
    [$s] = $t->request('/store-api/context', method: 'GET', ip: $listed, headers: ['sw-access-key' => $key]);
    $e($s === 200, 'Listed address blocked outside the login: ' . $s);
    $t->set('trustedNetworks', '2001:db8:abcd::/48');
    [$s] = $t->login('nobody-' . bin2hex(random_bytes(3)), 'wrong', $listed);
    $e($s !== 403, 'Trusted network refused by the reputation list: ' . $s);
    $t->set('trustedNetworks', ' ');
    $plan($pro, 'pro');
    [$s] = $t->login('nobody-' . bin2hex(random_bytes(3)), 'wrong', $listed);
    $e($s !== 403, 'Reputation list enforced without the feature: ' . $s);
    $e(!$sync->sync() && $reputation->count() === 0, 'Reputation list kept without the feature');
    $plan(Feature::ALL);

    $requests = [];
    $handler = static fn (): array => [503, []];
    $license->checkIn();
    $monitor = $calls('/v1/licenses/check-in')[0]['body']['monitorUrl'] ?? null;
    $e(is_string($monitor) && preg_match('#^https?://[^/]+(/.*)?/$#', $monitor) === 1, 'Monitor URL missing: ' . var_export($monitor, true));
    $e(($calls('/v1/licenses/check-in')[0]['body']['alertRecipients'] ?? null) === [], 'Empty recipient list not sent on Premium');
    $t->set('notificationRecipients', 'Ops@Shop.Example, ops@shop.example, it@shop.example');
    $requests = [];
    $license->checkIn();
    $recipients = $calls('/v1/licenses/check-in')[0]['body']['alertRecipients'] ?? null;
    $e($recipients === ['ops@shop.example', 'it@shop.example'], 'Recipients wrong: ' . json_encode($recipients));
    $plan($pro, 'pro');
    $requests = [];
    $license->checkIn();
    $e(!array_key_exists('monitorUrl', $calls('/v1/licenses/check-in')[0]['body'] ?? []), 'Monitor URL sent without the feature');
    $e(($calls('/v1/licenses/check-in')[0]['body']['alertRecipients'] ?? null) === ['ops@shop.example', 'it@shop.example'], 'Recipients not sent on Pro');
    $plan($basic, 'basic');
    $requests = [];
    $license->checkIn();
    $e(!array_key_exists('alertRecipients', $calls('/v1/licenses/check-in')[0]['body'] ?? []), 'Recipients sent on Basic');
    $t->set('notificationRecipients', '');
    $plan(Feature::ALL);
    $t->set('advisoryCheckEnabled', null);
    $e((new ScanSettings($container->get(SystemConfigService::class)))->isPackageAdvisoryCheckEnabled(), 'Advisory check not on by default');

    $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => ReportSnapshot::STATE_KEY]);
    $reports = new ReportSnapshot($cloud, $entitlements, $state, $db);
    $requests = [];
    $handler = static fn (string $path): array => $path === '/v1/reports/snapshot' ? [204, []] : [503, []];
    $e($reports->due() && $reports->send() && !$reports->due(), 'Snapshot not sent once a day');
    $snapshot = $calls('/v1/reports/snapshot')[0]['body'];
    $allowed = ['open_findings_critical', 'open_findings_high', 'open_findings_medium', 'failed_admin_logins', 'failed_customer_logins', 'blocked_ips', 'admins',
        'admins_without_2fa', 'leaked_passwords', 'weak_passwords', 'scan_age_hours'];
    $e($snapshot['day'] === gmdate('Y-m-d') && array_diff(array_keys($snapshot['metrics']), $allowed) === [] && isset($snapshot['metrics']['admins'])
        && array_filter($snapshot['metrics'], static fn ($value) => !is_int($value) || $value < 0) === [], 'Snapshot wrong: ' . json_encode($snapshot));
    $plan($basic, 'basic');
    $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => ReportSnapshot::STATE_KEY]);
    $requests = [];
    $e(!$reports->due() && !$reports->send() && $requests === [], 'Snapshot sent on Basic');
    $plan(Feature::ALL);

    $handler = static fn (string $path): array => $path === '/v1/services/status' ? [200, [
        'offsiteLog' => ['events' => 12, 'lastId' => 99, 'lastEventAt' => '2026-12-11T10:00:00Z'],
        'uptime' => ['state' => 'up', 'url' => 'https://shop.example/', 'since' => '2026-12-01T00:00:00Z', 'lastCheckedAt' => '2026-12-11T10:00:00Z', 'uptime24h' => 100, 'uptime7d' => 99.953],
        'reports' => null, 'vulnerabilities' => ['checkedAt' => null, 'affected' => null], 'ipReputation' => ['version' => 'v1', 'entries' => 3],
        'alerts' => ['recipients' => ['i***@shop.example', 42, 'o***@shop.example'], 'fallback' => false],
    ]] : [503, []];
    $status = (new CloudStatus($cloud, $entitlements, $rules, $forwarder, $reputation, new ArrayAdapter()))->get();
    $e($status['reachable'] && $status['services']['uptime']['state'] === 'up' && $status['services']['uptime']['uptime7d'] === 99.95
        && $status['services']['reports'] === null && $status['services']['alerts'] === ['recipients' => ['i***@shop.example', 'o***@shop.example'], 'fallback' => false]
        && $status['local']['offsiteLogEnabled'] === true, 'Status not parsed: ' . json_encode($status));
    $handler = static fn (): array => [503, []];
    $e(!(new CloudStatus($cloud, $entitlements, $rules, $forwarder, $reputation, new ArrayAdapter()))->get()['reachable'], 'Unreachable status reported as reachable');
    $e(LicenseRouteGuard::featureOf('api.action.s25_guard25.license_services') === LicenseRouteGuard::ANY, 'Status route not gated by the license');

    foreach ([DetectionRules::STATE_KEY, OffsiteLogForwarder::STATE_KEY, IpReputationSync::STATE_KEY, ReportSnapshot::STATE_KEY, CloudSync::STATE_KEY] as $stateKey) {
        $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => $stateKey]);
    }
    $container->get(DetectionRules::class)->forget();
    $insert('test.offsite_sync');
    $t->backendRequests = [];
    $container->get(CloudSync::class)->run();
    $paths = array_unique(array_column($t->backendRequests, 'path'));
    $e(array_diff(['/v1/rules', '/v1/activity', '/v1/ip-reputation', '/v1/reports/snapshot'], $paths) === [], 'Sync skipped a feature: ' . json_encode($paths));
    $e($container->get(DetectionRules::class)->version() === 'test' && !$container->get(CloudSync::class)->due(60), 'Sync did not store the rules');
    $plan($basic, 'basic');
    foreach ([DetectionRules::STATE_KEY, CloudSync::STATE_KEY] as $stateKey) {
        $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => $stateKey]);
    }
    $container->get(DetectionRules::class)->forget();
    $t->backendRequests = [];
    $container->get(CloudSync::class)->run();
    $e(!in_array('/v1/rules', array_column($t->backendRequests, 'path'), true), 'Detection rules requested for the malware scan without the firewall');
    $plan(null);
    $t->backendRequests = [];
    $container->get(CloudSync::class)->run();
    $e($t->backendRequests === [], 'Sync ran without a license');
}, 'Cloud service checks passed (rolled back)');
