<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Api\Util\AccessKeyHelper;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Network\AdminAllowlist;
use Symfony\Component\HttpFoundation\Request;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    unset($_SERVER[AdminAllowlist::ENV], $_ENV[AdminAllowlist::ENV]);
    putenv(AdminAllowlist::ENV);
    foreach (['twoFactorMode' => 'disabled', 'sensitiveActions' => false, 'protectLogin' => false, 'leakedPasswordCheck' => false, 'blockPersonalApiKeys' => false,
        'notificationsEnabled' => true, 'notifyAuthentication' => true, 'notificationMinSeverity' => 'low', 'trustedNetworks' => '', 'adminAllowlistEnabled' => false, 'adminAllowlist' => ''] as $k => $v) {
        $t->set($k, $v);
    }
    $inside = '198.51.100.20';
    $outside = '203.0.113.9';
    $last = static fn (string $event) => json_decode((string) $db->fetchOne('SELECT context FROM s25_guard25_audit WHERE event = :e ORDER BY id DESC LIMIT 1', ['e' => $event]), true) ?: [];

    $admin = $t->createUser(true);
    [, $outsideAuth] = $t->login($admin['username'], $admin['password'], $outside);
    [, $insideAuth] = $t->login($admin['username'], $admin['password'], $inside);
    $secret = bin2hex(random_bytes(30));
    $personal = AccessKeyHelper::generateAccessKey('user');
    $integration = AccessKeyHelper::generateAccessKey('integration');
    $db->insert('user_access_key', ['id' => Uuid::randomBytes(), 'user_id' => Uuid::fromHexToBytes($admin['id']), 'access_key' => $personal, 'secret_access_key' => password_hash($secret, PASSWORD_BCRYPT), 'created_at' => gmdate('Y-m-d H:i:s')]);
    $db->insert('integration', ['id' => Uuid::randomBytes(), 'label' => 's25-allowlist-test', 'admin' => 1, 'access_key' => $integration, 'secret_access_key' => password_hash($secret, PASSWORD_BCRYPT), 'created_at' => gmdate('Y-m-d H:i:s')]);
    [$s, $personalAuth] = $t->request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $personal, 'client_secret' => $secret], ip: $outside);
    $e($s === 200, 'Personal key baseline failed: ' . $s);

    $rejected = false;
    try {
        $t->set('adminAllowlistEnabled', true);
    } catch (Throwable) {
        $rejected = true;
    }
    $e($rejected, 'Allowlist enabled without any network');
    $rejected = false;
    try {
        $t->set('adminAllowlist', "198.51.100.0/24\nnot-a-network");
    } catch (Throwable) {
        $rejected = true;
    }
    $e($rejected, 'Invalid allowlist entry accepted');

    $t->set('adminAllowlist', '198.51.100.0/24');
    $t->set('adminAllowlistEnabled', true);

    [$s, $body] = $t->login($admin['username'], $admin['password'], $outside);
    $e($s === 403 && ($body['error'] ?? '') === 'access_denied', 'Login from outside the allowlist allowed: ' . $s);
    [$s] = $t->login($admin['username'], $admin['password'], $inside);
    $e($s === 200, 'Login from inside the allowlist refused: ' . $s);
    [$s] = $t->request('/api/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => 'administration', 'refresh_token' => $outsideAuth['refresh_token']], ip: $outside);
    $e($s === 403, 'Refresh from outside the allowlist allowed: ' . $s);

    $before = $t->auditCount('admin_login.network_blocked');
    [$s, $body] = $t->request('/api/product?limit=1', token: $insideAuth['access_token'], method: 'GET', ip: $outside);
    $e($s === 403 && ($body['error'] ?? '') === 'network_not_allowed', 'Existing token usable from outside the allowlist: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/status', token: $insideAuth['access_token'], method: 'GET', ip: $outside);
    $e($s === 403, 'Exempt 2FA route reachable from outside the allowlist: ' . $s);
    $e($t->auditCount('admin_login.network_blocked') === $before + 1, 'Repeated blocks from one address not throttled in the audit log');
    $c = $last('admin_login.network_blocked');
    $e(($c['client_ip'] ?? '') === $outside && ($c['method'] ?? '') === 'api' && ($c['severity'] ?? '') === 'high', 'Block not audited: ' . json_encode($c));
    $e((int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'authentication' AND subject LIKE '%Allowlist%'") >= 1, 'No alert for blocked access');
    [$s] = $t->request('/api/product?limit=1', token: $insideAuth['access_token'], method: 'GET', ip: $inside);
    $e($s === 200, 'Token refused inside the allowlist: ' . $s);

    [$s] = $t->request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $personal, 'client_secret' => $secret], ip: $outside);
    $e($s === 403, 'Personal API key token issued outside the allowlist: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $personalAuth['access_token'], method: 'GET', ip: $outside);
    $e($s === 403, 'Personal API key token usable outside the allowlist: ' . $s);
    [$s, $machine] = $t->request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $integration, 'client_secret' => $secret], ip: $outside);
    $e($s === 200, 'Integration blocked by the Administration allowlist: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $machine['access_token'], method: 'GET', ip: $outside);
    $e($s === 200, 'Integration token blocked by the Administration allowlist: ' . $s);

    $admin403 = $t->kernel->handle(Request::create('/admin', 'GET', [], [], [], ['REMOTE_ADDR' => $outside, 'HTTP_HOST' => 'localhost']));
    $e($admin403->getStatusCode() === 403, 'Administration page reachable from outside the allowlist: ' . $admin403->getStatusCode());
    $accessKey = $db->fetchOne('SELECT access_key FROM sales_channel WHERE access_key IS NOT NULL LIMIT 1');
    $store = $t->kernel->handle(Request::create('/store-api/context', 'GET', [], [], [], ['REMOTE_ADDR' => $outside, 'HTTP_HOST' => 'localhost', 'HTTP_SW_ACCESS_KEY' => $accessKey]));
    $e($store->getStatusCode() === 200, 'Store API affected by the Administration allowlist: ' . $store->getStatusCode());

    [$s, $status] = $t->request('/api/_action/s25-guard25/admin-allowlist', token: $insideAuth['access_token'], method: 'GET', ip: $inside);
    $e($s === 200 && $status['enforced'] === true && $status['clientAllowed'] === true && $status['networks'] === 1 && $status['clientIp'] === $inside, 'Allowlist status wrong: ' . json_encode($status));

    $_SERVER[AdminAllowlist::ENV] = 'off';
    [$s] = $t->login($admin['username'], $admin['password'], $outside);
    $e($s === 200, 'Server-side way out (environment) did not disable the allowlist: ' . $s);
    unset($_SERVER[AdminAllowlist::ENV]);
    [$s] = $t->login($admin['username'], $admin['password'], $outside);
    $e($s === 403, 'Allowlist not enforced again without the environment variable: ' . $s);

    $t->license(array_values(array_diff(Feature::ALL, [Feature::IP_BLOCKING])));
    [$s] = $t->login($admin['username'], $admin['password'], $outside);
    $e($s === 200, 'Allowlist enforced without the ip_blocking feature: ' . $s);
    $t->license();

    $t->lock()->unlock('kernel test (rolled back)', null);
    [$s, $body] = $t->request('/api/_action/s25-guard25/configuration', ['values' => ['adminAllowlist' => '192.0.2.0/24']], $insideAuth['access_token'], ip: $inside);
    $e($s === 400 && str_contains((string) json_encode($body), $inside), 'Administrator saved an allowlist without their own address: ' . $s . json_encode($body));
    $e($t->config->getString('Solu1Guard25.config.adminAllowlist') === '198.51.100.0/24', 'Refused allowlist was stored');
    [$s] = $t->request('/api/_action/s25-guard25/configuration', ['values' => ['adminAllowlist' => "198.51.100.0/24\n192.0.2.0/24"]], $insideAuth['access_token'], ip: $inside);
    $e($s === 200, 'Valid allowlist change refused: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/configuration', ['values' => ['adminAllowlistEnabled' => false]], $insideAuth['access_token'], ip: $inside);
    $e($s === 200, 'Disabling the allowlist refused: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/configuration', ['values' => ['adminAllowlist' => '192.0.2.0/24']], $insideAuth['access_token'], ip: $inside);
    $e($s === 400, 'Disabled allowlist without the own address saved: ' . $s);
    [$s] = $t->login($admin['username'], $admin['password'], $outside);
    $e($s === 200, 'Disabled allowlist still enforced: ' . $s);
    $t->set('adminAllowlist', '192.0.2.0/24');
    $t->set('adminAllowlistEnabled', true);
    $e($t->config->getBool('Solu1Guard25.config.adminAllowlistEnabled'), 'Server-side (CLI) change of the allowlist refused');
}, 'Administration network allowlist checks passed (rolled back)');
