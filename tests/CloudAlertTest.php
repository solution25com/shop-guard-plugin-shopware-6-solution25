<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Psr\Log\NullLogger;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Audit\SecurityLogger;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\License\BackendClient;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\License\LicenseKeyCipher;
use Solu1Guard25\License\LicenseService;
use Solu1Guard25\License\LicenseSettings;
use Solu1Guard25\License\LicenseStore;
use Solu1Guard25\License\TelemetryCollector;
use Solu1Guard25\Cloud\MonitorUrl;
use Solu1Guard25\Notification\Alert;
use Solu1Guard25\Notification\CloudAlertDelivery;
use Solu1Guard25\Notification\NotificationDispatcher;
use Solu1Guard25\Notification\NotificationService;
use Solu1Guard25\Notification\NotificationSettings;
use Solu1Guard25\Notification\RecipientResolver;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

$t = new KernelTestHelper();
require __DIR__ . '/StubMailSender.php';
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    $container = $t->kernel->getContainer();
    foreach (['twoFactorMode' => 'optional', 'sensitiveActions' => false, 'notificationsEnabled' => true, 'notifyAdminChanges' => true,
        'notificationMinSeverity' => 'low', 'ownerNotificationsEnabled' => true, 'notificationRecipients' => 'soc@example.invalid'] as $k => $v) {
        $t->set($k, $v);
    }
    $t->config->set('core.mailerSettings.disableDelivery', false);
    $t->config->set('core.staging', false);
    $db->executeStatement("UPDATE s25_guard25_notification SET status = 'sent' WHERE status IN ('pending', 'sending')");

    $requests = [];
    $handler = static fn (string $path, array $body): array => [503, ['error' => ['code' => 'unavailable', 'message' => 'x']]];
    $http = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, &$handler): MockResponse {
        $path = (string) parse_url($url, PHP_URL_PATH);
        $body = json_decode((string) ($options['body'] ?? '{}'), true);
        $requests[] = ['path' => $path, 'body' => is_array($body) ? $body : []];
        [$status, $payload] = $handler($path, is_array($body) ? $body : []);

        return new MockResponse((string) json_encode($payload), ['http_code' => $status]);
    });
    $alertCalls = static function () use (&$requests): array {
        return array_values(array_filter($requests, static fn (array $request): bool => $request['path'] === CloudAlertDelivery::PATH));
    };
    $settings = new LicenseSettings();
    $store = new LicenseStore($db);
    $entitlements = new Entitlements($store, $settings, $t->installationId());
    $backend = new BackendClient($http, $settings);
    $audit = new SecurityLogger($db, new NullLogger(), $container->get('event_dispatcher'), $entitlements);
    $notificationSettings = new NotificationSettings($container->get(SystemConfigService::class));
    $resolver = new RecipientResolver($db, $notificationSettings);
    $license = new LicenseService($store, $backend, $settings, new LicenseKeyCipher((string) $container->getParameter('kernel.secret')), $entitlements,
        new TelemetryCollector($db), $t->installationId(), $db, $audit, '6.7.16.2', new MonitorUrl($db), $resolver);
    $cloudDelivery = new CloudAlertDelivery($db, new CloudClient($backend, $license), $entitlements, $resolver, $audit);
    $mailer = new StubMailSender();
    $dispatcher = new NotificationDispatcher($db, $mailer, $t->config, new NullLogger(), true, $cloudDelivery);
    $service = new NotificationService($db, $notificationSettings, $resolver, $t->config, 'test', null, '', $entitlements);
    $plan = static function (?array $features, string $name = 'enterprise') use ($t, $entitlements): void {
        $t->license($features, $name);
        $entitlements->reset();
    };
    $pro = ['ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'security_scan', 'firewall', 'email_alerts', 'vulnerability_alerts', 'security_reports'];
    $admin = $t->createUser(true);
    $adminEmail = strtolower($admin['username'] . '@example.invalid');
    $localRecipients = $resolver->resolve();
    $e(in_array($adminEmail, $localRecipients, true) && in_array('soc@example.invalid', $localRecipients, true), 'Local recipients missing');
    $rowsOf = static fn (string $scope): array => $db->fetchAllAssociative(
        'SELECT id, recipient, channel, status, attempts, last_error FROM s25_guard25_notification WHERE subject LIKE :s ORDER BY id', ['s' => '%' . $scope . '%']
    );
    $alert = static fn (string $scope, array $owners = []): Alert => new Alert('admin_change', 'high', 'Cloud ' . $scope, 'Cloud test', ['Account' => 'someone'],
        'Check.', 'cloud-test-' . $scope, null, $owners);

    $plan($pro, 'pro');
    $ownerEmail = 'owner-' . bin2hex(random_bytes(3)) . '@example.invalid';
    $e($service->notify($alert('one', [$ownerEmail])) === 2 && $service->notify($alert('one', [$ownerEmail])) === 0, 'Cloud alert not queued once with its owner mail');
    $rows = $rowsOf('Cloud one');
    $e(count($rows) === 2 && $rows[0]['channel'] === 'cloud' && $rows[0]['recipient'] === NotificationService::CLOUD_RECIPIENT
        && $rows[1]['channel'] === 'mail' && $rows[1]['recipient'] === $ownerEmail, 'Administrators not routed to the cloud or owner not local: ' . json_encode($rows));

    $t->config->set('core.mailerSettings.disableDelivery', true);
    $t->config->set('core.staging', true);
    $db->executeStatement("DELETE FROM s25_guard25_notification WHERE type = 'shop_change'");
    $handler = static fn (string $path, array $body): array => $path === CloudAlertDelivery::PATH ? [200, ['sent' => count($body['alerts']), 'held' => 0]] : [503, []];
    $result = $dispatcher->deliverDue(100);
    $rows = $rowsOf('Cloud one');
    $e($result['cloud'] === 1 && $rows[0]['status'] === 'sent' && $rows[1]['status'] === 'suppressed', 'Disabled Shopware mail silenced the cloud alert: ' . json_encode([$result, $rows]));
    $sent = $alertCalls()[0]['body'] ?? [];
    $first = $sent['alerts'][0] ?? [];
    $e(($sent['cooldownMinutes'] ?? null) === CloudAlertDelivery::COOLDOWN_MINUTES && count($sent['alerts']) === 1 && $first['id'] === (int) $rows[0]['id']
        && $first['severity'] === 'high' && $first['event'] === 'admin_change' && $first['subject'] === '[guard25] Cloud one'
        && in_array('Account: someone', $first['lines'], true) && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/', $first['occurredAt']) === 1
        && array_keys($first) === ['id', 'event', 'severity', 'subject', 'lines', 'occurredAt'], 'Cloud alert body wrong: ' . json_encode($sent));
    $e(!str_contains(json_encode($sent), $ownerEmail) && !str_contains(json_encode($sent), 'soc@example.invalid'), 'Recipients sent with the alert');
    $t->config->set('core.mailerSettings.disableDelivery', false);
    $t->config->set('core.staging', false);
    $db->executeStatement("DELETE FROM s25_guard25_notification WHERE type = 'shop_change'");

    $requests = [];
    $audit->warning('x', ['event' => 'admin.user_created', 'target' => 'cloud-event-' . bin2hex(random_bytes(3)), 'severity' => 'medium']);
    $auditId = (int) $db->fetchOne("SELECT id FROM s25_guard25_audit WHERE event = 'admin.user_created' ORDER BY id DESC LIMIT 1");
    $policyRows = $db->fetchAllAssociative('SELECT channel FROM s25_guard25_notification WHERE audit_id = :a', ['a' => $auditId]);
    $e(array_column($policyRows, 'channel') === ['cloud'], 'Audit event not alerted through one cloud row: ' . json_encode($policyRows));
    $dispatcher->deliverDue(100);
    $e(($alertCalls()[0]['body']['alerts'][0]['event'] ?? null) === 'admin.user_created', 'Cloud alert does not carry the audit event name');

    for ($i = 0; $i < 60; ++$i) {
        $service->notify($alert('batch-' . $i));
    }
    $requests = [];
    $result = $dispatcher->deliverDue(500);
    $sizes = array_map(static fn (array $request): int => count($request['body']['alerts']), $alertCalls());
    $e($result['cloud'] === 60 && $sizes === [50, 10], 'Cloud alerts not batched by 50: ' . json_encode([$result, $sizes]));

    $requests = [];
    $mailer->sent = [];
    $fallbackBefore = $t->auditCount(CloudAlertDelivery::EVENT);
    $handler = static fn (string $path): array => [403, ['error' => ['code' => 'feature_not_in_plan', 'message' => 'x']]];
    $service->notify($alert('plan'));
    $result = $dispatcher->deliverDue(100);
    $rows = $rowsOf('Cloud plan');
    $cloudRow = $rows[0];
    $local = array_slice($rows, 1);
    $e($result['fallback'] === 1 && $cloudRow['status'] === 'fallback' && str_contains((string) $cloudRow['last_error'], 'not in the plan')
        && count($local) === count($localRecipients) && array_unique(array_column($local, 'status')) === ['sent']
        && count($mailer->sent) === count($localRecipients), 'Plan refusal did not fall back to local mail: ' . json_encode([$result, $rows]));
    $e(count($alertCalls()) === 1, 'Plan refusal retried');
    $e($t->auditCount(CloudAlertDelivery::EVENT) === $fallbackBefore + 1
        && $db->fetchOne('SELECT context FROM s25_guard25_audit WHERE event = :e ORDER BY id DESC LIMIT 1', ['e' => CloudAlertDelivery::EVENT]) === json_encode(['result' => 'feature_not_in_plan', 'count' => '1']),
        'Fallback not audited with its reason');
    $e($dispatcher->deliverDue(100)['sent'] === 0 && count($mailer->sent) === count($localRecipients), 'Fallback mailed twice');

    $requests = [];
    $handler = static fn (string $path): array => [503, ['error' => ['code' => 'unavailable', 'message' => 'x']]];
    $service->notify($alert('retry'));
    $result = $dispatcher->deliverDue(100);
    $row = $rowsOf('Cloud retry')[0];
    $later = (int) $db->fetchOne('SELECT next_attempt_at > UTC_TIMESTAMP(3) FROM s25_guard25_notification WHERE id = :id', ['id' => $row['id']]);
    $e($result['retry'] === 1 && $row['status'] === 'pending' && (int) $row['attempts'] === 1 && $later === 1 && count($rowsOf('Cloud retry')) === 1,
        'Unreachable cloud not retried with backoff: ' . json_encode([$result, $row]));
    $e($dispatcher->deliverDue(100)['retry'] === 0, 'Retried before the backoff elapsed');
    $db->executeStatement('UPDATE s25_guard25_notification SET attempts = :a, next_attempt_at = UTC_TIMESTAMP(3) WHERE id = :id', ['a' => NotificationDispatcher::MAX_ATTEMPTS - 1, 'id' => $row['id']]);
    $mailer->sent = [];
    $result = $dispatcher->deliverDue(100);
    $rows = $rowsOf('Cloud retry');
    $e($result['fallback'] === 1 && $rows[0]['status'] === 'fallback' && count($rows) === 1 + count($localRecipients) && count($mailer->sent) === count($localRecipients),
        'Last cloud attempt did not fall back to local mail: ' . json_encode([$result, $rows]));

    $requests = [];
    $handler = static fn (string $path): array => [400, ['error' => ['code' => 'invalid_request', 'message' => 'x']]];
    $service->notify($alert('rejected'));
    $dispatcher->deliverDue(100);
    $e($rowsOf('Cloud rejected')[0]['status'] === 'fallback' && count($alertCalls()) === 1, 'Rejected alert not sent locally at once');

    $requests = [];
    $handler = static fn (string $path, array $body): array => [200, ['sent' => count($body['alerts'] ?? []), 'held' => 0]];
    $service->notify($alert('expired'));
    $db->executeStatement('UPDATE s25_guard25_notification SET created_at = UTC_TIMESTAMP(3) - INTERVAL 3 HOUR WHERE subject LIKE :s', ['s' => '%Cloud expired%']);
    $dispatcher->deliverDue(100);
    $e($rowsOf('Cloud expired')[0]['status'] === 'fallback' && $alertCalls() === [], 'Expired alert sent to the cloud instead of locally');

    $service->notify($alert('disconnected'));
    $plan(null);
    $requests = [];
    $dispatcher->deliverDue(100);
    $rows = $rowsOf('Cloud disconnected');
    $e($rows[0]['status'] === 'fallback' && str_contains((string) $rows[0]['last_error'], 'inactive or disconnected') && $alertCalls() === []
        && count($rows) === 1 + count($localRecipients), 'Disconnected license did not fall back to local mail: ' . json_encode($rows));
    $e($service->notify($alert('unlicensed')) === count($localRecipients) && array_unique(array_column($rowsOf('Cloud unlicensed'), 'channel')) === ['mail'],
        'Alert routed to the cloud without a license');
    $plan(['ip_blocking', 'activity_log']);
    $e(!$service->cloudDelivery(), 'Cloud alerts used without email_alerts in the plan');
    $plan(Feature::ALL);
    $e($service->cloudDelivery(), 'Cloud alerts not used with email_alerts in the plan');

    [, $auth] = $t->login($admin['username'], $admin['password']);
    $token = $auth['access_token'] ?? null;
    $e(is_string($token), 'Admin login failed');
    $route = '/api/_action/s25-guard25/cloud-activity';
    [$s, $b] = $t->request('/api/_action/s25-guard25/notifications', token: $token, method: 'GET');
    $e($s === 200 && ($b['delivery']['channel'] ?? null) === 'cloud' && ($b['delivery']['mailDisabled'] ?? null) === false && array_key_exists('channel', $b['data'][0] ?? []),
        'Notification list does not report the cloud route: ' . json_encode($b['delivery'] ?? null));

    $t->backendRequests = [];
    $t->backend = static function (string $path, array $body): ?array {
        if ($path !== '/v1/activity/list') {
            return null;
        }

        return [200, ['events' => [
            ['id' => 4711, 'event' => 'admin.user_created', 'occurredAt' => '2026-12-11T10:00:00.123Z', 'receivedAt' => '2026-12-11T10:00:01.000Z',
                'context' => ['actor' => 'admin', 'client_ip' => '203.0.113.7', 'nested' => ['x' => 1], 'Bad-Key' => 'x']],
            ['id' => 4710, 'event' => '<script>', 'occurredAt' => '2026-12-11T09:00:00Z', 'context' => []],
            ['id' => 'x', 'event' => 'admin.user_deleted'],
        ], 'next' => 4600]];
    };
    [$s, $b] = $t->request($route . '?before=5000&limit=500', token: $token, method: 'GET');
    $sent = $t->backendRequests[count($t->backendRequests) - 1]['body'] ?? [];
    $e($sent === ['limit' => 100, 'instanceOnly' => true, 'before' => 5000], 'Activity list request wrong: ' . json_encode($sent));
    $e($s === 200 && $b['available'] === true && $b['next'] === 4600 && count($b['events']) === 1 && $b['events'][0]['id'] === 4711
        && $b['events'][0]['occurredAt'] === '2026-12-11 10:00:00.123' && $b['events'][0]['context'] === ['actor' => 'admin', 'client_ip' => '203.0.113.7'],
        'Activity history not passed through safely: ' . json_encode($b));
    [, $b] = $t->request($route, token: $token, method: 'GET');
    $sent = $t->backendRequests[count($t->backendRequests) - 1]['body'] ?? [];
    $e($sent === ['limit' => 50, 'instanceOnly' => true], 'First page request wrong: ' . json_encode($sent));
    $t->backend = static fn (string $path): ?array => $path === '/v1/activity/list' ? [503, ['error' => ['code' => 'unavailable', 'message' => 'x']]] : null;
    [$s, $b] = $t->request($route, token: $token, method: 'GET');
    $e($s === 200 && $b['available'] === false && $b['reason'] === 'unavailable' && $b['events'] === [], 'Unreachable cloud not reported as unavailable: ' . json_encode($b));
    $t->backend = static fn (string $path): ?array => $path === '/v1/activity/list' ? [403, ['error' => ['code' => 'feature_not_in_plan', 'message' => 'x']]] : null;
    [, $b] = $t->request($route, token: $token, method: 'GET');
    $e($b['available'] === false && $b['reason'] === 'not_in_plan', 'Server plan refusal not reported: ' . json_encode($b));
    $t->backend = null;

    $t->license($pro, 'pro');
    [$s, $b] = $t->request($route, token: $token, method: 'GET');
    $e($s === 403 && ($b['error'] ?? null) === 'feature_not_in_plan', 'Cloud history open without offsite_log: ' . $s);
    $t->license(Feature::ALL);
    $viewer = $t->createUser(false, ['s25_guard25:read']);
    [, $viewerAuth] = $t->login($viewer['username'], $viewer['password']);
    [$s] = $t->request($route, token: $viewerAuth['access_token'], method: 'GET');
    $e($s === 200, 'Reader role cannot open the cloud history: ' . $s);
    $nobody = $t->createUser(false, ['product:read']);
    [, $nobodyAuth] = $t->login($nobody['username'], $nobody['password']);
    [$s] = $t->request($route, token: $nobodyAuth['access_token'], method: 'GET');
    $e($s === 403, 'Cloud history readable without s25_guard25:read: ' . $s);
}, 'Cloud alert delivery and cloud activity history checks passed (rolled back)');
