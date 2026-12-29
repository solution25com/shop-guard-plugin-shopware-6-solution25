<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $t->set('twoFactorMode', 'disabled');
    $t->set('protectLogin', true);
    $t->set('loginThreshold', 3);
    $t->set('lockMinutes', 30);
    $t->set('trustedNetworks', ' ');
    $user = $t->createUser(true);
    $attacker = '198.51.100.7';

    // No account enumeration: unknown user and wrong password look identical.
    [$s1, $b1] = $t->login('s25-no-such-user', 'wrong', $attacker);
    [$s2, $b2] = $t->login($user['username'], 'wrong', $attacker);
    $e($s1 === $s2 && $s1 === 400 && $b1 == $b2, "Responses differ for unknown user vs wrong password: $s1/$s2");
    [$s] = $t->login($user['username'], 'wrong', $attacker);
    $e($s === 400, 'Third failure not processed normally: ' . $s);
    $e($t->auditCount('admin_login.ip_locked') === 1, 'Lock event not audited');

    [$s, $b] = $t->login($user['username'], $user['password'], $attacker);
    $e($s === 429 && ($b['error'] ?? null) === 'temporarily_unavailable', 'Locked IP obtained a token: ' . $s);
    $until = (string) $t->db->fetchOne('SELECT locked_until FROM s25_guard25_login_attempt WHERE ip = :ip', ['ip' => $attacker]);
    $minutes = (strtotime($until . ' UTC') - time()) / 60;
    $e($minutes > 29 && $minutes <= 30, 'Initial lock is not 30 minutes: ' . $minutes);
    $error = $b['errors'][0] ?? [];
    $seconds = $error['meta']['parameters']['seconds'] ?? null;
    $e(($error['status'] ?? null) === '429' && ($error['code'] ?? null) === 'FRAMEWORK__AUTH_THROTTLED' && is_int($seconds)
        && $seconds > 29 * 60 && $seconds <= 30 * 60 + 1, 'Lockout response lacks the Administration throttle error: ' . json_encode($b));
    $t->db->executeStatement('UPDATE s25_guard25_login_attempt SET locked_until = UTC_TIMESTAMP(3) + INTERVAL 600000 MICROSECOND WHERE ip = :ip', ['ip' => $attacker]);
    [$s, $b] = $t->login($user['username'], $user['password'], $attacker);
    $e($s === 429 && ($b['errors'][0]['meta']['parameters']['seconds'] ?? null) === 1, 'Remaining lock seconds below one not raised to one: ' . json_encode($b));
    $t->db->executeStatement('UPDATE s25_guard25_login_attempt SET locked_until = :until WHERE ip = :ip', ['until' => $until, 'ip' => $attacker]);

    // Other addresses and the storefront remain available.
    [$s] = $t->login($user['username'], $user['password'], '203.0.113.9');
    $e($s === 200, 'Lock affected another IP: ' . $s);
    [$s] = $t->request('/', method: 'GET', ip: $attacker);
    $e($s !== 429, 'Storefront request from locked IP was blocked');
    [$s] = $t->request('/store-api/context', method: 'GET', ip: $attacker);
    $e($s !== 429, 'Store API request from locked IP was blocked');

    // Escalation: the first failure after an expired lock adds 30 minutes.
    $t->db->executeStatement('UPDATE s25_guard25_login_attempt SET locked_until = UTC_TIMESTAMP(3) - INTERVAL 1 SECOND WHERE ip = :ip', ['ip' => $attacker]);
    [$s] = $t->login($user['username'], 'wrong', $attacker);
    $e($s === 400, 'Failure after expiry not processed: ' . $s);
    $until = (string) $t->db->fetchOne('SELECT locked_until FROM s25_guard25_login_attempt WHERE ip = :ip', ['ip' => $attacker]);
    $minutes = (strtotime($until . ' UTC') - time()) / 60;
    $e($minutes > 59 && $minutes <= 60, 'Escalated lock is not 60 minutes: ' . $minutes);
    $e($t->auditCount('admin_login.ip_lock_extended') === 1, 'Lock extension not audited');

    // Manual removal by an administrator.
    [, $admin] = $t->login($user['username'], $user['password'], '203.0.113.9');
    [$s, $locks] = $t->request('/api/_action/s25-guard25/locks', token: $admin['access_token'], method: 'GET');
    $e($s === 200 && in_array($attacker, array_column($locks['data'], 'ip'), true), 'Lock list missing entry: ' . $s);
    [$s, $r] = $t->request('/api/_action/s25-guard25/lock/remove', ['ip' => $attacker], $admin['access_token']);
    $e($s === 200 && $r['removed'] === true, 'Lock removal failed: ' . $s);
    $e($t->auditCount('admin_login.ip_lock_removed') === 1, 'Lock removal not audited');
    [$s] = $t->login($user['username'], $user['password'], $attacker);
    $e($s === 200, 'Login after unlock failed: ' . $s);

    // Success resets the counter.
    $t->login($user['username'], 'wrong', $attacker);
    $t->login($user['username'], 'wrong', $attacker);
    $t->login($user['username'], $user['password'], $attacker);
    $e($t->db->fetchOne('SELECT 1 FROM s25_guard25_login_attempt WHERE ip = :ip', ['ip' => $attacker]) === false, 'Successful login did not reset the counter');

    // Trusted networks skip the lockout but never the password check.
    $t->set('trustedNetworks', "198.51.100.0/24\n2001:db8::/32");
    for ($i = 0; $i < 5; ++$i) {
        [$s] = $t->login($user['username'], 'wrong', $attacker);
        $e($s === 400, 'Trusted IP wrong password not rejected with 400: ' . $s);
    }
    $e($t->db->fetchOne('SELECT 1 FROM s25_guard25_login_attempt WHERE ip = :ip', ['ip' => $attacker]) === false, 'Trusted IP failures were counted');
    [$s] = $t->login($user['username'], 'wrong', '2001:db8::1');
    $e($s === 400, 'Trusted IPv6 wrong password accepted');

    // Spoofed forwarding header from an untrusted peer is ignored.
    $t->set('trustedNetworks', '203.0.113.0/24');
    $request = Symfony\Component\HttpFoundation\Request::create('/api/oauth/token', 'POST', [], [], [], [
        'REMOTE_ADDR' => '198.51.100.99', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5', 'HTTP_HOST' => 'localhost', 'CONTENT_TYPE' => 'application/json',
    ], json_encode(['grant_type' => 'password', 'client_id' => 'administration', 'username' => $user['username'], 'password' => 'wrong']));
    $t->kernel->handle($request);
    $e($t->db->fetchOne("SELECT failures FROM s25_guard25_login_attempt WHERE ip = '198.51.100.99'") == 1, 'X-Forwarded-For from untrusted peer was honoured');

    // IPv6: rotating addresses inside one /64 does not escape the lock.
    $t->set('trustedNetworks', ' ');
    for ($i = 1; $i <= 3; ++$i) {
        [$s] = $t->login($user['username'], 'wrong', '2001:db8:77:1::' . dechex($i));
        $e($s === 400, 'IPv6 failure ' . $i . ' not processed: ' . $s);
    }
    [$s] = $t->login($user['username'], $user['password'], '2001:db8:77:1:ffff::9');
    $e($s === 429, 'IPv6 address rotation inside the /64 escaped the lock: ' . $s);
    [$s] = $t->login($user['username'], $user['password'], '2001:db8:77:2::1');
    $e($s === 200, 'Lock spilled into a neighbouring /64: ' . $s);
    [$s, $r] = $t->request('/api/_action/s25-guard25/lock/remove', ['ip' => '2001:db8:77:1::/64'], $admin['access_token'], ip: '203.0.113.9');
    $e($s === 200 && $r['removed'] === true, 'IPv6 /64 lock removal failed: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/lock/remove', ['ip' => '2001:db8:77:1::1/64'], $admin['access_token'], ip: '203.0.113.9');
    $e($s === 400, 'Malformed lock key accepted: ' . $s);

    // Audit rows never contain secrets.
    $contexts = implode("\n", $t->db->fetchFirstColumn('SELECT context FROM s25_guard25_audit'));
    $e(!str_contains($contexts, $user['password']) && !str_contains($contexts, 'wrong'), 'Audit log contains a password');
}, 'Login protection checks passed (rolled back)');
