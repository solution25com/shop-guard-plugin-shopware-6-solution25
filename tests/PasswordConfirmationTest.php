<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Authentication\TwoFactor\Totp;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $t->license(['ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'firewall'], 'basic');
    foreach (['sensitiveActions' => true, 'endSessionsOnCredentialChange' => true, 'protectLogin' => true, 'leakedPasswordCheck' => false,
        'adminAllowlistEnabled' => false, 'enrollmentGraceDays' => 0] as $k => $v) {
        $t->set($k, $v);
    }
    $restricted = ['two_factor_enrollment_required', 'two_factor_verification_required', 'password_change_required', 'session_ended'];
    $localeId = (string) $t->db->fetchOne('SELECT LOWER(HEX(locale_id)) FROM user LIMIT 1');
    $totp = new Totp();

    foreach ([['disabled', false], ['optional', false], ['optional', true], ['required_admins', true], ['required', true]] as [$mode, $enrolled]) {
        $label = $mode . ($enrolled ? ' (enrolled)' : ' (not enrolled)');
        $t->set('twoFactorMode', $mode);
        $user = $t->createUser(true);
        [$s, $a] = $t->login($user['username'], $user['password']);
        $e($s === 200, $label . ': password login failed: ' . $s);
        if ($enrolled) {
            [$s, $enroll] = $t->request('/api/_action/s25-guard25/2fa/enroll', token: $a['access_token']);
            $e($s === 201, $label . ': enrollment failed: ' . $s);
            [$s] = $t->request('/api/_action/s25-guard25/2fa/confirm', ['code' => $totp->code($enroll['secret'], time()), 'refreshToken' => $a['refresh_token']], $a['access_token']);
            $e($s === 200, $label . ': confirmation failed: ' . $s);
        }
        [$s] = $t->request('/api/_info/me', token: $a['access_token'], method: 'GET');
        $e($s === 200, $label . ': session token refused before the password confirmation: ' . $s);

        [$s, $b] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified',
            'username' => $user['username'], 'password' => $user['password']]);
        $e($s === 200, $label . ': password confirmation grant failed: ' . $s);
        [$s, $body] = $t->request('/api/_action/s25-guard25/2fa/transfer', ['verifiedToken' => $a['access_token']], $b['access_token']);
        if ($enrolled) {
            $e($s === 200 && ($body['transferred'] ?? false) === true, $label . ': trust transfer failed: ' . $s . json_encode($body));
        } else {
            $e($s === 403 && !in_array($body['error'] ?? null, $restricted, true),
                $label . ': transfer refusal looks like a restricted session to the Administration: ' . $s . json_encode($body));
        }

        $roleId = Uuid::randomHex();
        [$s, $body] = $t->request('/api/acl-role', ['id' => $roleId, 'name' => 's25-confirm-role-' . $roleId, 'privileges' => ['product:read']], $b['access_token']);
        $e($s === 204, $label . ': role creation with the confirmation token failed: ' . $s . json_encode($body));
        $newId = Uuid::randomHex();
        [$s, $body] = $t->request('/api/user', ['id' => $newId, 'localeId' => $localeId, 'username' => 's25-confirm-' . $newId, 'firstName' => 'Confirm',
            'lastName' => 'Test', 'email' => 's25-confirm-' . $newId . '@example.invalid', 'password' => 'Confirm-Passw0rd-' . bin2hex(random_bytes(6)),
            'aclRoles' => [['id' => $roleId]]], $b['access_token']);
        $e($s === 204, $label . ': user creation with the confirmation token failed: ' . $s . json_encode($body));

        [$s, $body] = $t->request('/api/_info/me', token: $a['access_token'], method: 'GET');
        $e($s === 200, $label . ': session token restricted after creating a user and a role: ' . $s . json_encode($body));
        [$s, $refreshed] = $t->request('/api/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => 'administration', 'refresh_token' => $a['refresh_token']]);
        $e($s === 200 && isset($refreshed['access_token']), $label . ': refresh after creating a user and a role failed: ' . $s . json_encode($refreshed));
        [$s, $body] = $t->request('/api/_info/me', token: $refreshed['access_token'], method: 'GET');
        $e($s === 200, $label . ': refreshed session token restricted: ' . $s . json_encode($body));
        [$s] = $t->request('/api/product?limit=1', token: $refreshed['access_token'], method: 'GET');
        $e($s === 200, $label . ': refreshed session token refused: ' . $s);
        $e((int) $t->db->fetchOne('SELECT COUNT(*) FROM s25_guard25_admin_session WHERE user_id = :id AND kind = :k AND ended_at IS NOT NULL',
            ['id' => Uuid::fromHexToBytes($user['id']), 'k' => 'session']) === 0, $label . ': creating a user ended the creator\'s session');
    }

    $t->set('twoFactorMode', 'required');
    $user = $t->createUser(true);
    [, $a] = $t->login($user['username'], $user['password']);
    [, $b] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified',
        'username' => $user['username'], 'password' => $user['password']]);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/transfer', ['verifiedToken' => $a['access_token']], $b['access_token']);
    $e($s === 403, 'Unverified session token transferred its trust: ' . $s);
    $roleId = Uuid::randomHex();
    [$s, $body] = $t->request('/api/acl-role', ['id' => $roleId, 'name' => 's25-confirm-role-' . $roleId, 'privileges' => []], $b['access_token']);
    $e($s === 403 && ($body['error'] ?? null) === 'two_factor_enrollment_required', 'Confirmation token of an unenrolled user bypassed required 2FA: ' . $s . json_encode($body));

    $user = $t->createUser(true);
    [, $a] = $t->login($user['username'], $user['password']);
    [, $enroll] = $t->request('/api/_action/s25-guard25/2fa/enroll', token: $a['access_token']);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/confirm', ['code' => $totp->code($enroll['secret'], time()), 'refreshToken' => $a['refresh_token']], $a['access_token']);
    $e($s === 200, 'Confirmation for the trust expiry check failed: ' . $s);
    $t->db->executeStatement('UPDATE s25_guard25_verified_token SET expires_at = UTC_TIMESTAMP(3) + INTERVAL 60 SECOND WHERE token_hash = :hash',
        ['hash' => hash('sha256', $a['access_token'], true)]);
    [, $b] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified',
        'username' => $user['username'], 'password' => $user['password']]);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/transfer', ['verifiedToken' => $a['access_token']], $b['access_token']);
    $source = (string) $t->db->fetchOne('SELECT expires_at FROM s25_guard25_verified_token WHERE token_hash = :hash', ['hash' => hash('sha256', $a['access_token'], true)]);
    $copy = (string) $t->db->fetchOne('SELECT expires_at FROM s25_guard25_verified_token WHERE token_hash = :hash', ['hash' => hash('sha256', $b['access_token'], true)]);
    $e($s === 200 && $copy !== '' && $copy <= $source, 'Transferred trust outlives its source: ' . $source . ' < ' . $copy);
}, 'Password confirmation (user and role writes) checks passed (rolled back)');
