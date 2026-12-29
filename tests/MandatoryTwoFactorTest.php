<?php declare(strict_types=1);

/*
 * Phase 2 P0: mandatory 2FA for already authenticated administrators and the
 * OAuth password-grant boundary. Every assertion goes through the real HTTP
 * kernel (bearer validation, ACL, gate), not through service calls.
 */

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Authentication\TwoFactor\Totp;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $totp = new Totp();
    $t->set('twoFactorMode', 'disabled');
    $t->set('enrollmentGraceDays', 0);
    $t->set('sensitiveActions', false);

    $admin = $t->createUser(true);
    $staff = $t->createUser(false, ['product:read']);

    // 1. Administrator A logs in while 2FA is not required: full access.
    [$s, $a] = $t->login($admin['username'], $admin['password']);
    $e($s === 200, 'Baseline login failed: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $a['access_token'], method: 'GET');
    $e($s === 200, 'Baseline API access failed: ' . $s);

    // 2. Administrator B enables mandatory 2FA for administrators.
    $t->set('twoFactorMode', 'required_admins');

    // 3./4. A's existing token is restricted on the very next request — products,
    // orders, settings, users, plugins, direct writes alike.
    foreach ([['/api/product?limit=1', 'GET'], ['/api/order?limit=1', 'GET'], ['/api/_action/system-config?domain=core.basicInformation', 'GET'],
        ['/api/user?limit=1', 'GET'], ['/api/_action/extension/installed', 'GET'], ['/api/_info/me', 'GET']] as [$path, $method]) {
        [$s, $b] = $t->request($path, token: $a['access_token'], method: $method);
        $e($s === 403 && ($b['error'] ?? null) === 'two_factor_enrollment_required', "Existing session reached $path: $s");
    }
    [$s, $b] = $t->request('/api/product', ['name' => 'blocked', 'productNumber' => 'S25-' . Uuid::randomHex(), 'stock' => 1, 'taxId' => Uuid::randomHex(), 'price' => []], $a['access_token']);
    $e($s === 403 && ($b['error'] ?? null) === 'two_factor_enrollment_required', 'Existing session wrote a product: ' . $s);

    // Refreshing the pre-policy token yields another restricted token.
    [$s, $refreshed] = $t->request('/api/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => 'administration', 'refresh_token' => $a['refresh_token']]);
    $e($s === 200, 'Refresh failed: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $refreshed['access_token'], method: 'GET');
    $e($s === 403, 'Refreshed pre-policy token bypassed mandatory 2FA: ' . $s);

    // A fresh password grant is equally restricted (no unrestricted token without 2FA).
    [$s, $fresh] = $t->login($admin['username'], $admin['password']);
    $e($s === 200, 'Password grant failed: ' . $s);
    [$s] = $t->request('/api/category?limit=1', token: $fresh['access_token'], method: 'GET');
    $e($s === 403, 'Password-only token reached the Admin API: ' . $s);

    // Only the approved enrollment endpoints work; profile edits do not.
    [$s, $status] = $t->request('/api/_action/s25-guard25/2fa/status', token: $fresh['access_token'], method: 'GET');
    $e($s === 200 && $status['required'] === true && $status['enrolled'] === false, 'Status endpoint not available: ' . $s);
    [$s] = $t->request('/api/_info/me', ['firstName' => 'Hijack'], $fresh['access_token'], 'PATCH');
    $e($s === 403, 'Restricted user updated own profile: ' . $s);

    // Non-admin staff are not affected by required_admins; integrations never.
    [, $staffAuth] = $t->login($staff['username'], $staff['password']);
    [$s] = $t->request('/api/product?limit=1', token: $staffAuth['access_token'], method: 'GET');
    $e($s === 200, 'Non-admin blocked by required_admins: ' . $s);

    // Expired enrollment challenge cannot be confirmed.
    [$s, $enroll] = $t->request('/api/_action/s25-guard25/2fa/enroll', token: $fresh['access_token']);
    $e($s === 201, 'Enrollment start failed: ' . $s);
    $t->db->executeStatement('UPDATE s25_guard25_2fa SET pending_expires_at = UTC_TIMESTAMP(3) - INTERVAL 1 SECOND WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($admin['id'])]);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/confirm', ['code' => $totp->code($enroll['secret'], time())], $fresh['access_token']);
    $e($s === 400, 'Expired enrollment challenge accepted: ' . $s);

    // Enrollment in the restricted session restores access for that session.
    [$s, $enroll] = $t->request('/api/_action/s25-guard25/2fa/enroll', token: $fresh['access_token']);
    $e($s === 201, 'Enrollment restart failed: ' . $s);
    [$s, $confirmed] = $t->request('/api/_action/s25-guard25/2fa/confirm', ['code' => $totp->code($enroll['secret'], time()), 'refreshToken' => $fresh['refresh_token']], $fresh['access_token']);
    $e($s === 200 && count($confirmed['recoveryCodes']) === 10, 'Enrollment failed: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $fresh['access_token'], method: 'GET');
    $e($s === 200, 'Access not restored after enrollment: ' . $s);

    // Enrollment is not session verification: the older token (enrolled user,
    // unverified session) stays restricted until it presents a factor.
    [$s, $b] = $t->request('/api/product?limit=1', token: $refreshed['access_token'], method: 'GET');
    $e($s === 403 && ($b['error'] ?? null) === 'two_factor_verification_required', 'Enrolled but unverified session got access: ' . $s);
    // Wrong code, then a valid recovery code (single use).
    [$s] = $t->request('/api/_action/s25-guard25/2fa/verify', ['code' => '000000'], $refreshed['access_token']);
    $e($s === 400, 'Invalid second factor accepted: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/verify', ['code' => $confirmed['recoveryCodes'][0]], $refreshed['access_token']);
    $e($s === 200, 'Recovery code verification failed: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $refreshed['access_token'], method: 'GET');
    $e($s === 200, 'Verified session still blocked: ' . $s);
    [, $other] = $t->login($admin['username'], $admin['password']);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/verify', ['code' => $confirmed['recoveryCodes'][0]], $other['access_token']);
    $e($s === 400, 'Recovery code replayed on another session: ' . $s);

    // A completed challenge cannot be reused: the same TOTP step is rejected.
    $code = $totp->code($enroll['secret'], time() + 30);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/verify', ['code' => $code], $other['access_token']);
    $e($s === 200, 'TOTP verification failed: ' . $s);
    [, $third] = $t->login($admin['username'], $admin['password']);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/verify', ['code' => $code], $third['access_token']);
    $e($s === 400, 'TOTP code replayed: ' . $s);

    // Logout is allowed for a restricted session and revokes its refresh token.
    [$s] = $t->request('/api/_action/user/logout', token: $third['access_token']);
    $e($s === 204, 'Restricted session could not log out: ' . $s);
    [$s] = $t->request('/api/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => 'administration', 'refresh_token' => $third['refresh_token']]);
    $e($s >= 400, 'Refresh token survived logout: ' . $s);

    // Customer authentication (Store API) is untouched by Administration policy.
    $accessKey = $t->db->fetchOne("SELECT access_key FROM sales_channel WHERE type_id = UNHEX('8a243080f92e4c719546314b577cf82b') LIMIT 1");
    if (is_string($accessKey)) {
        $request = Symfony\Component\HttpFoundation\Request::create('/store-api/account/login', 'POST', [], [], [], [
            'REMOTE_ADDR' => '192.0.2.10', 'HTTP_HOST' => 'localhost', 'CONTENT_TYPE' => 'application/json', 'HTTP_SW_ACCESS_KEY' => $accessKey,
        ], json_encode(['email' => 'nobody@example.invalid', 'password' => 'wrong-password']));
        $response = $t->kernel->handle($request);
        $e(!str_contains((string) $response->getContent(), 'two_factor'), 'Store API login touched by 2FA policy');
        $e($response->getStatusCode() !== 403, 'Store API login blocked: ' . $response->getStatusCode());
    }
}, 'Mandatory 2FA and OAuth boundary checks passed (rolled back)');
