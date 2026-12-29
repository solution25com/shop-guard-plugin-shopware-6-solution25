<?php declare(strict_types=1);

use Shopware\Core\Framework\Adapter\Kernel\KernelFactory;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\Kernel;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Authentication\TwoFactor\Totp;
use Symfony\Component\Dotenv\Dotenv;
use Symfony\Component\HttpFoundation\Request;

$root = dirname(__DIR__, 4);
$loader = require $root . '/vendor/autoload.php';
$loader->addPsr4('Solu1Guard25\\', dirname(__DIR__) . '/src/');
(new Dotenv())->bootEnv($root . '/.env');
require __DIR__ . '/KernelTestHelper.php';
$licenseSecret = KernelTestHelper::licenseEnvironment();
$db = Kernel::getConnection();
$kernel = KernelFactory::create('prod', false, $loader, connection: $db);
$kernel->boot();
$config = $kernel->getContainer()->get(SystemConfigService::class);
$oldMode = $config->get('Solu1Guard25.config.twoFactorMode');
$oldSensitive = $config->get('Solu1Guard25.config.sensitiveActions');
$oldPersonal = $config->get('Solu1Guard25.config.blockPersonalApiKeys');
$id = Uuid::randomHex();
$username = 's25-test-' . $id;
$password = bin2hex(random_bytes(20));
$request = static function (string $path, array $data = [], ?string $token = null, string $method = 'POST') use ($kernel): array {
    $server = ['REMOTE_ADDR' => '192.0.2.234', 'HTTP_HOST' => 'localhost', 'CONTENT_TYPE' => 'application/json'];
    if ($token !== null) $server['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
    $req = Request::create($path, $method, [], [], [], $server, $method === 'GET' ? null : json_encode($data, JSON_THROW_ON_ERROR));
    $response = $kernel->handle($req);
    return [$response->getStatusCode(), json_decode($response->getContent(), true)];
};
$expect = static function (bool $condition, string $message): void {
    if (!$condition) throw new RuntimeException($message);
};
$db->beginTransaction();
KernelTestHelper::writeLicense($kernel, $db, $licenseSecret);
$lockService = $kernel->getContainer()->get(Solu1Guard25\ConfigLock\ConfigLockService::class);
$lockService->unlock('kernel test (rolled back)', null); // covers Unlocked Mode behaviour
try {
    $fixture = $db->fetchAssociative('SELECT * FROM user LIMIT 1');
    if (!$fixture) throw new RuntimeException('Existing user fixture required');
    $fixture['id'] = Uuid::fromHexToBytes($id);
    $fixture['username'] = $username;
    $fixture['email'] = $username . '@example.invalid';
    $fixture['password'] = password_hash($password, PASSWORD_BCRYPT);
    $fixture['active'] = 1;
    $fixture['admin'] = 1;
    $db->insert('user', $fixture);
    $config->set('Solu1Guard25.config.twoFactorMode', 'required');
    [$status, $auth] = $request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'username' => $username, 'password' => $password, 'scope' => 'write']);
    $expect($status === 200 && isset($auth['access_token']), 'Password login failed: HTTP ' . $status);
    $token = $auth['access_token'];
    [$status] = $request('/api/_info/me', token: $token, method: 'GET');
    $expect($status === 403, 'Unverified token accessed protected Admin API: ' . $status);
    [$status, $enrollment] = $request('/api/_action/s25-guard25/2fa/enroll', token: $token);
    $expect($status === 201 && isset($enrollment['secret']), 'Enrollment failed: HTTP ' . $status);
    $code = (new Totp())->code($enrollment['secret'], time());
    [$status, $result] = $request('/api/_action/s25-guard25/2fa/confirm', ['code' => $code], $token);
    $expect($status === 200 && count($result['recoveryCodes'] ?? []) === 10, 'Enrollment confirmation failed: HTTP ' . $status);
    [$status] = $request('/api/_action/s25-guard25/2fa/verify', ['code' => $result['recoveryCodes'][0]], $token);
    $expect($status === 200, 'Recovery verification failed: HTTP ' . $status);
    [$status] = $request('/api/_info/me', token: $token, method: 'GET');
    $expect($status === 200, 'Verified token could not access protected Admin API: ' . $status);
    [$status] = $request('/api/_action/s25-guard25/2fa/verify', ['code' => $result['recoveryCodes'][0]], $token);
    $expect($status === 400, 'Recovery replay was accepted: HTTP ' . $status);
    // A token verified without its refresh token does not start a session: the refreshed token stays blocked.
    [$status, $refreshed] = $request('/api/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => 'administration', 'refresh_token' => $auth['refresh_token']]);
    $expect($status === 200 && isset($refreshed['access_token']), 'Token refresh failed: HTTP ' . $status);
    [$status] = $request('/api/_info/me', token: $refreshed['access_token'], method: 'GET');
    $expect($status === 403, 'Refreshed token bypassed second factor: HTTP ' . $status);
    // Verifying with the refresh token binds a session that survives rotation.
    [$status] = $request('/api/_action/s25-guard25/2fa/verify', ['code' => $result['recoveryCodes'][1], 'refreshToken' => $refreshed['refresh_token']], $refreshed['access_token']);
    $expect($status === 200, 'Refreshed token verification failed: HTTP ' . $status);
    [$status, $rotated] = $request('/api/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => 'administration', 'refresh_token' => $refreshed['refresh_token']]);
    $expect($status === 200 && isset($rotated['access_token']), 'Second refresh failed: HTTP ' . $status);
    [$status] = $request('/api/_info/me', token: $rotated['access_token'], method: 'GET');
    $expect($status === 200, 'Verified session was lost on token rotation: HTTP ' . $status);
    // The rotated-away refresh token no longer carries the session (and core rejects it anyway).
    $expect((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_verified_session WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($id)]) === 1, 'Old session rows were not rotated');
    $refreshed = $rotated;
    $config->set('Solu1Guard25.config.sensitiveActions', true);
    $db->executeStatement('UPDATE s25_guard25_verified_token SET verified_at = UTC_TIMESTAMP(3) - INTERVAL 6 MINUTE WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($id)]);
    [$status] = $request('/api/product?limit=1', token: $refreshed['access_token'], method: 'GET');
    $expect($status === 200, 'Ordinary request required re-authentication: HTTP ' . $status);
    [$status, $denied] = $request('/api/user/' . $id, ['firstName' => 'Blocked'], $refreshed['access_token'], 'PATCH');
    $expect($status === 403 && ($denied['error'] ?? null) === 'two_factor_reauthentication_required', 'Sensitive user write bypassed recent verification');
    [$status, $denied] = $request('/api/_action/system-config/batch', ['null' => ['Solu1Guard25.config.twoFactorMode' => 'disabled']], $refreshed['access_token']);
    $expect($status === 403 && ($denied['error'] ?? null) === 'two_factor_reauthentication_required', 'Security config write bypassed recent verification: HTTP ' . $status);
    foreach (['/api/_action/s25-guard25/firewall/ban' => ['ip' => '198.51.100.90'], '/api/_action/s25-guard25/scan/accept-file-changes' => [], '/api/_action/s25-guard25/configuration' => ['values' => []]] as $url => $payload) {
        [$status, $denied] = $request($url, $payload, $refreshed['access_token']);
        $expect($status === 403 && ($denied['error'] ?? null) === 'two_factor_reauthentication_required', 'Sensitive Security Center action bypassed recent verification: ' . $url . ' HTTP ' . $status);
    }
    [$status] = $request('/api/_action/s25-guard25/2fa/verify', ['code' => $result['recoveryCodes'][2]], $refreshed['access_token']);
    $expect($status === 200, 'Re-authentication failed: HTTP ' . $status);
    // Shopware's native password re-confirmation issues a separate "user-verified" token.
    [$status, $userVerified] = $request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'username' => $username, 'password' => $password, 'scope' => 'user-verified']);
    $expect($status === 200, 'Password re-confirmation failed: HTTP ' . $status);
    [$status] = $request('/api/user/' . $id, ['firstName' => 'Allowed'], $userVerified['access_token'], 'PATCH');
    $expect($status === 403, 'Re-confirmation token bypassed 2FA: HTTP ' . $status);
    [$status] = $request('/api/_action/s25-guard25/2fa/transfer', ['verifiedToken' => 'forged'], $userVerified['access_token']);
    $expect($status === 403, 'Trust transfer accepted an unverified source token: HTTP ' . $status);
    [$status] = $request('/api/_action/s25-guard25/2fa/transfer', ['verifiedToken' => $refreshed['access_token']], $userVerified['access_token']);
    $expect($status === 200, 'Trust transfer failed: HTTP ' . $status);
    [$status, $body] = $request('/api/user/' . $id, ['firstName' => 'Allowed'], $userVerified['access_token'], 'PATCH');
    $expect($status === 204, 'Sensitive write after re-authentication failed: HTTP ' . $status . ' ' . json_encode($body));
    [$status] = $request('/api/_action/s25-guard25/2fa/disable', ['code' => '000000'], $refreshed['access_token']);
    $expect($status === 403, 'Disable was allowed while policy requires 2FA: HTTP ' . $status);
    // Budget is 6 reserved attempts per account; the rejected disable above used one.
    for ($i = 0; $i < 5; ++$i) {
        [$status] = $request('/api/_action/s25-guard25/2fa/verify', ['code' => 'invalid'], $refreshed['access_token']);
        $expect($status === ($i < 4 ? 400 : 429), 'Unexpected verification budget at attempt ' . ($i + 1) . ': ' . $status);
    }
    $config->set('Solu1Guard25.config.twoFactorMode', 'disabled');
    $config->set('Solu1Guard25.config.blockPersonalApiKeys', false);
    $secret = bin2hex(random_bytes(30));
    $personal = \Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateAccessKey('user');
    $integration = \Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateAccessKey('integration');
    $db->insert('user_access_key', ['id' => Uuid::randomBytes(), 'user_id' => Uuid::fromHexToBytes($id), 'access_key' => $personal, 'secret_access_key' => password_hash($secret, PASSWORD_BCRYPT), 'created_at' => gmdate('Y-m-d H:i:s')]);
    $db->insert('integration', ['id' => Uuid::randomBytes(), 'label' => 's25-authentication-test', 'admin' => 1, 'access_key' => $integration, 'secret_access_key' => password_hash($secret, PASSWORD_BCRYPT), 'created_at' => gmdate('Y-m-d H:i:s')]);
    [$status, $personalAuth] = $request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $personal, 'client_secret' => $secret]);
    $expect($status === 200, 'Personal credential baseline failed: HTTP ' . $status);
    // Optional mode does not demand 2FA, so personal keys keep working;
    // once the policy requires 2FA for the user, the issued token is refused.
    $config->set('Solu1Guard25.config.twoFactorMode', 'optional');
    [$status] = $request('/api/product?limit=1', token: $personalAuth['access_token'], method: 'GET');
    $expect($status === 200, 'Personal key blocked although 2FA is optional: HTTP ' . $status);
    $config->set('Solu1Guard25.config.twoFactorMode', 'required_admins');
    [$status] = $request('/api/product?limit=1', token: $personalAuth['access_token'], method: 'GET');
    $expect($status === 403, 'Personal key of an administrator bypassed required 2FA: HTTP ' . $status);
    $config->set('Solu1Guard25.config.twoFactorMode', 'disabled');
    $config->set('Solu1Guard25.config.blockPersonalApiKeys', true);
    [$status] = $request('/api/product?limit=1', token: $personalAuth['access_token'], method: 'GET');
    $expect($status === 403, 'Previously issued personal token bypassed policy: HTTP ' . $status);
    [$status] = $request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $personal, 'client_secret' => $secret]);
    $expect($status === 403, 'New personal token was not blocked: HTTP ' . $status);
    [$status, $machineAuth] = $request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $integration, 'client_secret' => $secret]);
    $expect($status === 200, 'Machine credential was blocked: HTTP ' . $status);
    [$status] = $request('/api/product?limit=1', token: $machineAuth['access_token'], method: 'GET');
    $expect($status === 200, 'Machine token could not access Admin API: HTTP ' . $status);
    echo "Authentication flow checks passed (rolled back)\n";
} finally {
    $db->rollBack();
    $lockService->runTrusted(static function () use ($config, $oldMode, $oldSensitive, $oldPersonal): void {
        $config->set('Solu1Guard25.config.twoFactorMode', $oldMode);
        $config->set('Solu1Guard25.config.sensitiveActions', $oldSensitive);
        $config->set('Solu1Guard25.config.blockPersonalApiKeys', $oldPersonal);
    });
    $kernel->shutdown();
}
