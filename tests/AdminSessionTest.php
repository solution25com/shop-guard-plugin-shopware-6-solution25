<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Authentication\TwoFactor\Totp;
use Solu1Guard25\License\Feature;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    $totp = new Totp();
    foreach (['twoFactorMode' => 'disabled', 'sensitiveActions' => false, 'protectLogin' => false, 'leakedPasswordCheck' => false,
        'endSessionsOnCredentialChange' => true, 'notificationsEnabled' => true, 'notificationMinSeverity' => 'low', 'adminAllowlistEnabled' => false] as $k => $v) {
        $t->set($k, $v);
    }
    $firefox = ['User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0'];
    $safari = ['User-Agent' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15'];
    $refresh = static fn (array $auth, string $ip = '192.0.2.234') => $t->request('/api/oauth/token', ['grant_type' => 'refresh_token', 'client_id' => 'administration', 'refresh_token' => $auth['refresh_token']], ip: $ip);
    $coreRows = static fn (string $userId) => (int) $db->fetchOne('SELECT COUNT(*) FROM refresh_token WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($userId)]);
    $last = static fn (string $event) => json_decode((string) $db->fetchOne('SELECT context FROM s25_guard25_audit WHERE event = :e ORDER BY id DESC LIMIT 1', ['e' => $event]), true) ?: [];

    $user = $t->createUser(false, ['product:read']);
    [$s, $a] = $t->login($user['username'], $user['password'], '198.51.100.7', $firefox);
    $e($s === 200, 'Login A failed: ' . $s);
    [$s, $list] = $t->request('/api/_action/s25-guard25/sessions', token: $a['access_token'], method: 'GET');
    $e($s === 200 && count($list['data']) === 1 && $list['data'][0]['current'] === true, 'Own session not listed: ' . $s . json_encode($list));
    $e($list['data'][0]['ip'] === '198.51.100.7' && str_contains($list['data'][0]['device'], 'Firefox on Windows'), 'Session metadata missing: ' . json_encode($list['data'][0]));
    $sessionA = $list['data'][0]['id'];

    [$s, $a2] = $refresh($a, '198.51.100.8');
    $e($s === 200, 'Refresh failed: ' . $s);
    [$s, $list] = $t->request('/api/_action/s25-guard25/sessions', token: $a2['access_token'], method: 'GET');
    $e($s === 200 && count($list['data']) === 1 && $list['data'][0]['id'] === $sessionA && $list['data'][0]['current'] && $list['data'][0]['ip'] === '198.51.100.8',
        'Refresh did not stay on the same session: ' . json_encode($list));
    $a = $a2;

    [, $b] = $t->login($user['username'], $user['password'], '203.0.113.5', $safari);
    [, $c] = $t->login($user['username'], $user['password'], '203.0.113.6', $safari);
    [, $verify] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified', 'username' => $user['username'], 'password' => $user['password']]);
    [$s, $list] = $t->request('/api/_action/s25-guard25/sessions', token: $a['access_token'], method: 'GET');
    $e(count($list['data']) === 3, 'Password confirmations listed as sessions or sessions missing: ' . json_encode($list));
    $sessionB = current(array_filter($list['data'], static fn ($row) => $row['ip'] === '203.0.113.5'))['id'];

    $coreBefore = $coreRows($user['id']);
    [$s, $body] = $t->request('/api/_action/s25-guard25/sessions/' . $sessionB . '/end', [], $a['access_token']);
    $e($s === 200 && $body['ended'] === 1, 'Ending a session failed: ' . $s . json_encode($body));
    [$s, $body] = $t->request('/api/product?limit=1', token: $b['access_token'], method: 'GET');
    $e($s === 401 && ($body['error'] ?? '') === 'session_ended', 'Ended session access token still works: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/status', token: $b['access_token'], method: 'GET');
    $e($s === 401, 'Ended session reached an exempt 2FA route: ' . $s);
    [$s, $body] = $refresh($b);
    $e($s === 401 && ($body['error'] ?? '') === 'invalid_grant', 'Ended session refresh token still works: ' . $s);
    $e($coreRows($user['id']) === $coreBefore - 1, 'Core refresh token of the ended session was not removed');
    [$s] = $t->request('/api/product?limit=1', token: $a['access_token'], method: 'GET');
    $e($s === 200, 'Current session affected by ending another session: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $c['access_token'], method: 'GET');
    $e($s === 200, 'Unrelated session affected: ' . $s);
    $ended = $last('session.ended');
    $e(($ended['user_id'] ?? '') === $user['id'] && ($ended['count'] ?? '') === '1' && ($ended['method'] ?? '') === 'manual', 'Session end not audited: ' . json_encode($ended));

    [$s] = $t->request('/api/_action/s25-guard25/sessions/' . $sessionB . '/end', [], $c['access_token']);
    $e($s === 404, 'Already ended session ended again: ' . $s);

    $other = $t->createUser(false);
    [, $otherAuth] = $t->login($other['username'], $other['password']);
    [$s, $otherList] = $t->request('/api/_action/s25-guard25/sessions', token: $otherAuth['access_token'], method: 'GET');
    [$s] = $t->request('/api/_action/s25-guard25/sessions/' . $otherList['data'][0]['id'] . '/end', [], $a['access_token']);
    $e($s === 404, 'A user ended another user\'s session through the self-service route: ' . $s);

    [$s, $body] = $t->request('/api/_action/s25-guard25/sessions/end-others', [], $a['access_token']);
    $e($s === 200 && $body['ended'] >= 2, 'End others failed: ' . $s . json_encode($body));
    [$s] = $t->request('/api/product?limit=1', token: $c['access_token'], method: 'GET');
    $e($s === 401, 'Other session survived end-others: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $verify['access_token'], method: 'GET');
    $e($s === 401, 'Password confirmation token survived end-others: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $a['access_token'], method: 'GET');
    $e($s === 200, 'End-others ended the current session: ' . $s);
    [$s] = $refresh($a);
    $e($s === 200, 'End-others ended the current refresh token: ' . $s);

    $admin = $t->createUser(true);
    [, $adminAuth] = $t->login($admin['username'], $admin['password']);
    [$s, $body] = $t->request('/api/_action/s25-guard25/sessions/user/' . $other['id'], token: $adminAuth['access_token'], method: 'GET');
    $e($s === 200 && count($body['data']) === 1, 'Administrator could not list another user\'s sessions: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/sessions/user/' . $admin['id'], token: $a['access_token'], method: 'GET');
    $e($s === 403, 'Non-privileged user listed another user\'s sessions: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/sessions/user/' . $admin['id'] . '/end', [], $a['access_token']);
    $e($s === 403, 'Non-privileged user ended another user\'s sessions: ' . $s);
    $manager = $t->createUser(false, ['user:read', 'user:update', 'acl_role:read', 'acl_user_role:read']);
    [, $managerAuth] = $t->login($manager['username'], $manager['password']);
    [$s, $body] = $t->request('/api/_action/s25-guard25/sessions/user/' . $admin['id'] . '/end', [], $managerAuth['access_token']);
    $e($s === 403 && ($body['error'] ?? '') === 'insufficient_privileges', 'Non-administrator ended an administrator\'s sessions: ' . $s . json_encode($body));
    $before = (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'admin_change' AND recipient = :r", ['r' => strtolower($other['username'] . '@example.invalid')]);
    [$s, $body] = $t->request('/api/_action/s25-guard25/sessions/user/' . $other['id'] . '/end', [], $adminAuth['access_token']);
    $e($s === 200 && $body['ended'] === 1, 'Administrator could not end another user\'s sessions: ' . $s . json_encode($body));
    [$s] = $t->request('/api/product?limit=1', token: $otherAuth['access_token'], method: 'GET');
    $e($s === 401, 'Session survived the administrator ending it: ' . $s);
    $e($coreRows($other['id']) === 0, 'Refresh tokens of the target survived');
    $e(($last('session.ended')['severity'] ?? '') === 'medium', 'Session end by another user not rated medium');
    $after = (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'admin_change' AND recipient = :r", ['r' => strtolower($other['username'] . '@example.invalid')]);
    $e($after === $before + 1, 'Owner not told that their sessions were ended');

    [, $p1] = $t->login($user['username'], $user['password']);
    [, $verifiedAdmin] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified', 'username' => $admin['username'], 'password' => $admin['password']]);
    [$s] = $t->request('/api/user/' . $user['id'], ['password' => 'Changed-Passw0rd-' . bin2hex(random_bytes(4))], $verifiedAdmin['access_token'], 'PATCH');
    $e($s === 204, 'Password change failed: ' . $s);
    $auto = $last('session.ended');
    $e(($auto['method'] ?? '') === 'automatic' && ($auto['result'] ?? '') === 'password changed' && ($auto['user_id'] ?? '') === $user['id'], 'Password change did not end sessions: ' . json_encode($auto));
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_admin_session WHERE user_id = :id AND ended_at IS NULL', ['id' => Uuid::fromHexToBytes($user['id'])]) === 0, 'Tracked sessions survived a password change');
    [$s] = $refresh($p1);
    $e($s === 401, 'Refresh survived the password change: ' . $s);

    $t->set('twoFactorMode', 'required');
    $twoFa = $t->createUser(true);
    [, $x] = $t->login($twoFa['username'], $twoFa['password']);
    [$s, $enroll] = $t->request('/api/_action/s25-guard25/2fa/enroll', token: $x['access_token']);
    $e($s === 201, 'Enrollment failed: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/confirm', ['code' => $totp->code($enroll['secret'], time()), 'refreshToken' => $x['refresh_token']], $x['access_token']);
    $e($s === 200, 'Confirmation failed: ' . $s);
    [, $y] = $t->login($twoFa['username'], $twoFa['password'], '203.0.113.9');
    $twoFaId = Uuid::fromHexToBytes($twoFa['id']);
    $db->executeStatement('UPDATE s25_guard25_2fa SET last_accepted_step = -1 WHERE user_id = :id', ['id' => $twoFaId]);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/verify', ['code' => $totp->code($enroll['secret'], time()), 'refreshToken' => $y['refresh_token']], $y['access_token']);
    $e($s === 200, 'Verification of the second session failed: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $y['access_token'], method: 'GET');
    $e($s === 200, 'Verified second session refused: ' . $s);
    [$s, $list] = $t->request('/api/_action/s25-guard25/sessions', token: $x['access_token'], method: 'GET');
    $sessionY = current(array_filter($list['data'], static fn ($row) => !$row['current']))['id'] ?? null;
    $e($s === 200 && count($list['data']) === 2 && $sessionY !== null, 'Sessions of the 2FA user not listed: ' . $s . json_encode($list));
    [$s] = $t->request('/api/_action/s25-guard25/sessions/' . $sessionY . '/end', [], $x['access_token']);
    $e($s === 200, 'Ending the verified session failed: ' . $s);
    [$s, $body] = $t->request('/api/product?limit=1', token: $y['access_token'], method: 'GET');
    $e($s === 401 && ($body['error'] ?? '') === 'session_ended', 'Ended verified session still works: ' . $s);
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_verified_token WHERE token_hash = :h', ['h' => hash('sha256', $y['access_token'], true)]) === 0, 'Verified token of the ended session kept');
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_verified_session WHERE refresh_hash = :h', ['h' => hash('sha256', $y['refresh_token'], true)]) === 0, 'Verified session of the ended session kept');
    $db->executeStatement('UPDATE s25_guard25_2fa SET last_accepted_step = -1 WHERE user_id = :id', ['id' => $twoFaId]);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/verify', ['code' => $totp->code($enroll['secret'], time()), 'refreshToken' => $y['refresh_token']], $y['access_token']);
    $e($s === 401, 'Ended session was re-verified with a code: ' . $s);
    [$s] = $refresh($y);
    $e($s === 401, 'Ended verified session refreshed: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $x['access_token'], method: 'GET');
    $e($s === 200, 'Current verified session lost access: ' . $s);
    [$s, $x2] = $refresh($x);
    $e($s === 200, 'Current verified session could not refresh: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $x2['access_token'], method: 'GET');
    $e($s === 200, 'Refreshed verified session lost its verification: ' . $s);

    [, $z] = $t->login($twoFa['username'], $twoFa['password'], '203.0.113.10');
    [$s] = $t->request('/api/product?limit=1', token: $z['access_token'], method: 'GET');
    $e($s === 403, 'Password-only session of a 2FA user reached the Admin API: ' . $s);
    $t->set('twoFactorMode', 'optional');
    $db->executeStatement('UPDATE s25_guard25_2fa SET last_accepted_step = -1 WHERE user_id = :id', ['id' => $twoFaId]);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/disable', ['code' => $totp->code($enroll['secret'], time())], $x2['access_token']);
    $e($s === 200, 'Disabling 2FA failed: ' . $s);
    $auto = $last('session.ended');
    $e(($auto['result'] ?? '') === 'two-factor disabled' && ($auto['user_id'] ?? '') === $twoFa['id'], '2FA change did not end the other sessions: ' . json_encode($auto));
    [$s] = $t->request('/api/product?limit=1', token: $z['access_token'], method: 'GET');
    $e($s === 401, 'Other session survived the 2FA change: ' . $s);
    [$s] = $t->request('/api/product?limit=1', token: $x2['access_token'], method: 'GET');
    $e($s === 200, 'The session that changed 2FA was ended: ' . $s);
    $t->set('twoFactorMode', 'disabled');

    $t->set('endSessionsOnCredentialChange', false);
    [, $q1] = $t->login($admin['username'], $admin['password']);
    [, $q2] = $t->login($admin['username'], $admin['password']);
    $before = $t->auditCount('session.ended');
    $container = $t->kernel->getContainer();
    $service = new \Solu1Guard25\Session\SessionService(new \Solu1Guard25\Session\SessionStore($db),
        new \Solu1Guard25\Audit\SecurityLogger($db, new \Psr\Log\NullLogger(), $container->get('event_dispatcher')), $t->config, $container->get(\Solu1Guard25\License\Entitlements::class));
    $service->endAfterCredentialChange($admin['id'], 'two-factor reset', null, ['actor' => 'test', 'actor_id' => null, 'source' => 'CLI']);
    $e($t->auditCount('session.ended') === $before, 'Automatic end ran although the setting is off');
    $t->set('endSessionsOnCredentialChange', true);

    $t->license(array_values(array_diff(Feature::ALL, [Feature::TWO_FACTOR])));
    [$s, $body] = $t->request('/api/_action/s25-guard25/sessions', token: $q1['access_token'], method: 'GET');
    $e($s === 403 && ($body['error'] ?? '') === 'feature_not_in_plan', 'Session routes reachable without the two_factor feature: ' . $s);
    $t->license();

    $db->executeStatement('UPDATE s25_guard25_session_token SET expires_at = UTC_TIMESTAMP(3) - INTERVAL 1 SECOND WHERE session_id IN (SELECT id FROM s25_guard25_admin_session WHERE ended_at IS NOT NULL)');
    $handler = new \Solu1Guard25\Retention\CleanupSecurityDataTaskHandler($container->get('scheduled_task.repository'), new \Psr\Log\NullLogger(), $db, $t->config,
        new \Solu1Guard25\Audit\SecurityLogger($db, new \Psr\Log\NullLogger()));
    $result = $handler->cleanup(new DateTimeImmutable('now', new DateTimeZone('UTC')));
    $e($result['session_tokens'] > 0 && $result['admin_sessions'] === 0, 'Cleanup removed ended sessions before their refresh token expired: ' . json_encode($result));
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_admin_session WHERE ended_at IS NOT NULL') > 0, 'Ended sessions dropped while their refresh token could still be used');
    $db->executeStatement('UPDATE s25_guard25_admin_session SET expires_at = UTC_TIMESTAMP(3) - INTERVAL 1 SECOND WHERE ended_at IS NOT NULL');
    $result = $handler->cleanup(new DateTimeImmutable('now', new DateTimeZone('UTC')));
    $e($result['admin_sessions'] > 0, 'Cleanup did not remove expired ended sessions: ' . json_encode($result));
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_admin_session WHERE ended_at IS NOT NULL') === 0, 'Ended sessions kept after cleanup');
    [$s] = $t->request('/api/product?limit=1', token: $q2['access_token'], method: 'GET');
    $e($s === 200, 'Active session removed by cleanup: ' . $s);
}, 'Administration session management checks passed (rolled back)');
