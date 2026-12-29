<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Psr\Log\NullLogger;
use Solu1Guard25\Audit\SecurityLogger;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\License\LicenseSettings;
use Solu1Guard25\License\LicenseStore;
use Solu1Guard25\Scanner\IssueStore;
use Solu1Guard25\Scanner\ScanService;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    $basic = ['ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan'];
    $pro = [...$basic, 'two_factor', 'security_scan', 'firewall', 'email_alerts', 'vulnerability_alerts', 'security_reports'];
    $api = '/api/_action/s25-guard25/';
    $t->set('twoFactorMode', 'optional');
    $admin = $t->createUser(true);
    [, $auth] = $t->login($admin['username'], $admin['password']);
    $token = $auth['access_token'];

    $t->license(null);
    [$s, $b] = $t->request($api . 'audit', token: $token, method: 'GET');
    $e($s === 403 && ($b['error'] ?? null) === 'license_inactive', 'Audit log readable without a license: ' . $s);
    [$s] = $t->request($api . 'configuration', token: $token, method: 'GET');
    $e($s === 403, 'Settings readable without a license');
    [$s, $b] = $t->request($api . 'license', token: $token, method: 'GET');
    $e($s === 200 && $b['state'] === 'not_activated' && $b['active'] === false, 'License page not reachable without a license');
    [$s, $b] = $t->request($api . 'license/plans', token: $token, method: 'GET');
    $e($s === 200 && \is_bool($b['available'] ?? null) && \is_array($b['features'] ?? null), 'Plan features not readable without a license: ' . $s);
    [$s] = $t->request($api . 'config-lock', token: $token, method: 'GET');
    $e($s === 200, 'Lock status not readable without a license');

    $t->license($basic, 'basic');
    [$s, $b] = $t->request($api . 'notifications', token: $token, method: 'GET');
    $e($s === 403 && ($b['error'] ?? null) === 'feature_not_in_plan', 'Notifications readable on Basic');
    [$s] = $t->request($api . '2fa/status', token: $token, method: 'GET');
    $e($s === 403, 'Two-factor routes open on Basic');
    [$s] = $t->request($api . 'audit', token: $token, method: 'GET');
    $e($s === 200, 'Audit log refused on Basic');
    [$s] = $t->request($api . 'scan/cloud-log', token: $token, method: 'GET');
    $e($s === 403, 'Cloud check log open on Basic');

    $t->set('twoFactorMode', 'required');
    $t->set('enrollmentGraceDays', 0);
    $t->license();
    [$s, $b] = $t->request('/api/_info/me', token: $token, method: 'GET');
    $e($s === 403 && ($b['error'] ?? null) === 'two_factor_enrollment_required', 'Mandatory 2FA not enforced with Premium: ' . $s);
    $t->license($basic, 'basic');
    [$s] = $t->request('/api/_info/me', token: $token, method: 'GET');
    $e($s === 200, 'Mandatory 2FA enforced on a plan without two-factor login: ' . $s);
    $t->license(null);
    [$s] = $t->request('/api/_info/me', token: $token, method: 'GET');
    $e($s === 200, 'Mandatory 2FA enforced without a license');
    $t->set('twoFactorMode', 'optional');

    $t->trusted(fn () => $t->lock()->lock('kernel test (rolled back)'));
    $t->license();
    $threshold = (int) $t->config->get('Solu1Guard25.config.loginThreshold');
    [$s] = $t->request($api . 'configuration', ['values' => ['loginThreshold' => $threshold + 1]], $token);
    $e($s !== 200 && (int) $t->config->get('Solu1Guard25.config.loginThreshold') === $threshold, 'Locked configuration changed with Premium');
    $t->license($basic, 'basic');
    [$s, $b] = $t->request($api . 'config-lock', token: $token, method: 'GET');
    $e($s === 200 && $b['enforced'] === true && $b['lock']['mode'] === 'locked', 'Lock not enforced on Basic: ' . json_encode($b));
    [$s] = $t->request($api . 'configuration', ['values' => ['loginThreshold' => $threshold + 1]], $token);
    $e($s === 403 && (int) $t->config->get('Solu1Guard25.config.loginThreshold') === $threshold, 'Locked configuration changed on Basic: ' . $s);
    [$s, $b] = $t->request('/api/_action/system-config', ['Solu1Guard25.config.loginThreshold' => $threshold + 1], $token);
    $e($s === 403 && (int) $t->config->get('Solu1Guard25.config.loginThreshold') === $threshold, 'Locked system-config write accepted on Basic: ' . $s);
    $t->license(null);
    [$s, $b] = $t->request($api . 'config-lock', token: $token, method: 'GET');
    $e($s === 200 && $b['enforced'] === false && !$t->lock()->enforced(), 'Lock reported as enforced without a license');

    $entitlements = new Entitlements(new LicenseStore($db), new LicenseSettings(), $t->installationId());
    $logger = new SecurityLogger($db, new NullLogger(), null, $entitlements);
    $t->license(null);
    $entitlements->reset();
    $before = $t->auditCount('admin.user_created');
    $licenseBefore = $t->auditCount('license.status_changed');
    $logger->warning('x', ['event' => 'admin.user_created']);
    $logger->warning('x', ['event' => 'license.status_changed']);
    $e($t->auditCount('admin.user_created') === $before && $t->auditCount('license.status_changed') === $licenseBefore + 1, 'Audit log written while inactive, or license events dropped');

    $scan = new ScanService($db, new IssueStore($db), $t->kernel->getContainer()->get('messenger.default_bus'), new NullLogger(), new NullLogger(), [], $entitlements);
    $t->license($pro, 'pro');
    $entitlements->reset();
    $e($scan->stageAllowed('files') && $scan->stageAllowed('users') && !$scan->stageAllowed('cloud'), 'Scan stages not gated by plan');
    $t->license($basic, 'basic');
    $entitlements->reset();
    $e($scan->stageAllowed('malware') && !$scan->stageAllowed('vulnerabilities'), 'Security scan stages allowed on Basic');
    $t->license([...$basic, 'two_factor', 'firewall'], 'basic');
    [$s, $b] = $t->request($api . 'scan/status', token: $token, method: 'GET');
    $expected = array_combine(ScanService::STAGE_ORDER, array_map(static fn (string $n) => \in_array($n, ['files', 'public', 'malware'], true), ScanService::STAGE_ORDER));
    $e($s === 200 && ($b['stageAvailability'] ?? null) === $expected, 'Scan stage availability wrong on Basic: ' . $s . json_encode($b['stageAvailability'] ?? null));
    [$s, $b] = $t->request($api . 'configuration', token: $token, method: 'GET');
    $fields = array_column(array_merge(...array_column($b['categories'] ?? [], 'fields')), null, 'name');
    $e($s === 200 && !array_filter($fields, static fn (array $f) => !\is_bool($f['available'] ?? null)), 'Configuration fields lack the plan availability');
    foreach (['notifyWeakPasswords', 'weakPasswordAuditEnabled', 'advisoryCheckEnabled', 'alertSlackUrl', 'offsiteLogEnabled', 'authFailedTotpThreshold'] as $name) {
        $e($fields[$name]['available'] === false && $fields[$name]['status'] === 'inactive', 'Setting outside the Basic plan reported as available: ' . $name . json_encode($fields[$name]));
    }
    foreach (['protectLogin', 'twoFactorMode', 'probeBlocking', 'leakedPasswordCheck', 'automaticScans', 'notificationRecipients', 'auditRetentionDays'] as $name) {
        $e($fields[$name]['available'] === true, 'Setting in the Basic plan reported as unavailable: ' . $name);
    }
    $t->license();
    [$s, $b] = $t->request($api . 'configuration', token: $token, method: 'GET');
    $e($s === 200 && !array_filter(array_merge(...array_column($b['categories'], 'fields')), static fn (array $f) => $f['available'] !== true), 'Setting unavailable with every feature');
    $t->license($basic, 'basic');
    $entitlements->reset();

    $t->license();
    [$s, $b] = $t->request($api . 'license/deactivate', [], $token);
    $e($s === 403 && ($b['error'] ?? null) === 'reauthentication_required', 'Disconnect without a password accepted: ' . $s);
    [$s, $b] = $t->request($api . 'license/deactivate', ['password' => 'wrong-' . $admin['password']], $token);
    $e($s === 403 && ($b['error'] ?? null) === 'reauthentication_required', 'Disconnect with a wrong password accepted');
    [$s, $b] = $t->request($api . 'license/activate', ['licenseKey' => 'S25-SW-ZZZZZZ-YYYYYY-XXXXXX-WWWWWW'], $token);
    $e($s === 403 && ($b['error'] ?? null) === 'reauthentication_required', 'Replacing an active license without a password accepted');
    [$s, $b] = $t->request($api . 'license/deactivate', ['password' => $admin['password']], $token);
    $e($s === 400 && ($b['error'] ?? null) === 'unavailable' && (new LicenseStore($db))->load() !== null, 'Disconnect with the right password not passed to the license service: ' . $s . json_encode($b));
    $e(!str_contains((string) json_encode($db->fetchFirstColumn("SELECT context FROM s25_guard25_audit ORDER BY id DESC LIMIT 20")), $admin['password']), 'Password logged');

    $t->license(null);
    [$s, $b] = $t->request($api . 'license/activate', ['licenseKey' => 'S25-SW-ZZZZZZ-YYYYYY-XXXXXX-WWWWWW'], $token);
    $e($s === 400 && ($b['error'] ?? null) === 'unavailable', 'First activation asked for a password: ' . $s . json_encode($b));
    $e(Feature::ALL === array_values(array_unique(Feature::ALL)) && \count(Feature::ALL) === 20, 'Feature list changed');
}, 'License gate checks passed (rolled back)');
