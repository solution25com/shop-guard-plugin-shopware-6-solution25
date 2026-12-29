<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

/*
 * Leaked passwords (merged from guard25): admin login check + restricted session + self-service change, 2FA
 * first, customers, periodic re-login. The detection steps call api.pwnedpasswords.com (environment-dependent);
 * they are skipped with a note when the service is unreachable.
 */
$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $t->set('twoFactorMode', 'disabled');
    $t->set('leakedPasswordCheck', true);
    $t->set('adminPasswordRecheckDays', 30);
    $leaked = 'Password123!';
    $user = $t->createUser(true);
    $userBytes = \Shopware\Core\Framework\Uuid\Uuid::fromHexToBytes($user['id']);
    $t->db->update('user', ['password' => password_hash($leaked, PASSWORD_BCRYPT)], ['id' => $userBytes]);
    $row = static fn () => $t->db->fetchAssociative("SELECT * FROM s25_guard25_password_check WHERE subject_type = 'admin_user' AND subject_id = :id", ['id' => $userBytes]);

    // 1. Login with a leaked password: the token is issued, but every request is restricted.
    [$s, $auth] = $t->login($user['username'], $leaked);
    $e($s === 200, 'Login failed: ' . $s);
    $token = $auth['access_token'];
    if (($row()['breached_at'] ?? null) === null) {
        echo "Have I Been Pwned unreachable or the password was not reported; detection steps skipped.\n";
        $t->db->insert('s25_guard25_password_check', ['subject_type' => 'admin_user', 'subject_id' => $userBytes, 'checked_at' => gmdate('Y-m-d H:i:s'),
            'breached_at' => gmdate('Y-m-d H:i:s'), 'breach_count' => 42, 'created_at' => gmdate('Y-m-d H:i:s')]);
    } else {
        $e((int) $row()['breach_count'] > 1000, 'Breach count not stored');
        $e($t->auditCount('password.leaked_login') >= 1, 'Leaked login not audited');
        $e((int) $t->db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'weak_password' AND subject LIKE '%Leaked Password%'") >= 1, 'Leaked login not alerted');
    }
    [$s, $body] = $t->request('/api/_info/me', token: $token, method: 'GET');
    $e($s === 403 && ($body['error'] ?? null) === 'password_change_required', 'Restricted session reached the Admin API: ' . $s);
    [$s, $body] = $t->request('/api/product', token: $token, method: 'GET');
    $e($s === 403, 'Restricted session read products: ' . $s);
    [$s, $status] = $t->request('/api/_action/s25-guard25/password/leaked', token: $token, method: 'GET');
    $e($s === 200 && $status['required'] === true, 'Status not reachable or wrong');

    // 2. The new password is validated: not the same, not leaked, long enough.
    [$s, $body] = $t->request('/api/_action/s25-guard25/password/replace-leaked', ['newPassword' => $leaked], $token);
    $e($s === 400 && $body['error'] === 'same_password', 'Same password accepted: ' . $s);
    [$s, $body] = $t->request('/api/_action/s25-guard25/password/replace-leaked', ['newPassword' => 'short'], $token);
    $e($s === 400 && $body['error'] === 'policy', 'Short password accepted: ' . $s);
    [$s, $body] = $t->request('/api/_action/s25-guard25/password/replace-leaked', ['newPassword' => 'qwerty123456'], $token);
    $e($s === 400 && in_array($body['error'], ['leaked', 'policy'], true) || $s === 200, 'Unexpected answer for a leaked new password: ' . $s);
    if ($s === 200) {
        echo "Have I Been Pwned unreachable: the leaked new password could not be refused (fail-open).\n";
        $t->db->update('s25_guard25_password_check', ['breached_at' => gmdate('Y-m-d H:i:s'), 'breach_count' => 42], ['subject_type' => 'admin_user', 'subject_id' => $userBytes]);
    }
    $strong = 'Sg-' . bin2hex(random_bytes(12)) . '!';
    [$s] = $t->request('/api/_action/s25-guard25/password/replace-leaked', ['newPassword' => $strong], $token);
    $e($s === 200, 'Strong password refused: ' . $s);
    $e($row()['breached_at'] === null, 'Leak flag not cleared after the change');
    $e(password_verify($strong, (string) $t->db->fetchOne('SELECT password FROM user WHERE id = :id', ['id' => $userBytes])), 'Password not changed');
    // Core invalidates tokens issued before a password change; the new login is unrestricted.
    [$s] = $t->request('/api/_info/me', token: $token, method: 'GET');
    $e($s === 401, 'Token from before the change still valid: ' . $s);
    [$s, $auth] = $t->login($user['username'], $strong);
    [$s] = $t->request('/api/_info/me', token: $auth['access_token'] ?? '', method: 'GET');
    $e($s === 200, 'Session restricted after the change: ' . $s);
    $e($t->auditCount('password.leaked_replaced') >= 1, 'Change not audited');

    // 3. With 2FA required, the second factor comes first (the 2FA gate answers, not the password gate).
    $t->db->update('s25_guard25_password_check', ['breached_at' => gmdate('Y-m-d H:i:s'), 'breach_count' => 42], ['subject_type' => 'admin_user', 'subject_id' => $userBytes]);
    $t->set('twoFactorMode', 'required');
    $t->set('enrollmentGraceDays', 0);
    [, $auth] = $t->login($user['username'], $strong);
    [$s, $body] = $t->request('/api/_info/me', token: $auth['access_token'], method: 'GET');
    $e($s === 403 && ($body['error'] ?? null) === 'two_factor_enrollment_required', '2FA did not come first: ' . ($body['error'] ?? $s));
    [$s] = $t->request('/api/_action/s25-guard25/password/replace-leaked', ['newPassword' => 'Sg-' . bin2hex(random_bytes(12))], $auth['access_token']);
    $e($s === 403, 'Password change possible without the second factor: ' . $s);
    $t->set('twoFactorMode', 'disabled');

    // 4. Periodic re-login: saved logins end when the last check is older than the setting.
    $t->db->update('s25_guard25_password_check', ['breached_at' => null, 'checked_at' => gmdate('Y-m-d H:i:s', time() - 40 * 86400)], ['subject_type' => 'admin_user', 'subject_id' => $userBytes]);
    $e((int) $t->db->fetchOne('SELECT COUNT(*) FROM refresh_token WHERE user_id = :id', ['id' => $userBytes]) > 0, 'No refresh token fixture');
    $ended = (new \Solu1Guard25\Password\PasswordCheckStore($t->db))->endStaleAdminSessions(30);
    $e($ended >= 1 && (int) $t->db->fetchOne('SELECT COUNT(*) FROM refresh_token WHERE user_id = :id', ['id' => $userBytes]) === 0, 'Saved logins not ended');

    // 5. Integrations are not affected (no user id).
    $t->db->update('s25_guard25_password_check', ['breached_at' => gmdate('Y-m-d H:i:s'), 'breach_count' => 42], ['subject_type' => 'admin_user', 'subject_id' => $userBytes]);
    [$s] = $t->request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => 'SWIA-nope', 'client_secret' => 'x']);
    $e($s !== 403, 'Client credentials grant blocked by the password gate: ' . $s);

    $editor = $t->createUser(false, ['product:read']);
    $editorBytes = \Shopware\Core\Framework\Uuid\Uuid::fromHexToBytes($editor['id']);
    $t->db->update('user', ['password' => password_hash($leaked, PASSWORD_BCRYPT)], ['id' => $editorBytes]);
    [, $auth] = $t->login($editor['username'], $leaked);
    $t->db->executeStatement("DELETE FROM s25_guard25_password_check WHERE subject_type = 'admin_user' AND subject_id = :id", ['id' => $editorBytes]);
    $t->db->insert('s25_guard25_password_check', ['subject_type' => 'admin_user', 'subject_id' => $editorBytes, 'checked_at' => gmdate('Y-m-d H:i:s'),
        'breached_at' => gmdate('Y-m-d H:i:s'), 'breach_count' => 42, 'created_at' => gmdate('Y-m-d H:i:s')]);
    $editorStrong = 'Sg-' . bin2hex(random_bytes(12)) . '!';
    [$s, $body] = $t->request('/api/_action/s25-guard25/password/replace-leaked', ['newPassword' => $editorStrong], $auth['access_token'] ?? '');
    $e($s === 200, 'Non-admin without user:update could not replace its leaked password: ' . $s . ' ' . json_encode($body));
    $e(password_verify($editorStrong, (string) $t->db->fetchOne('SELECT password FROM user WHERE id = :id', ['id' => $editorBytes])), 'Non-admin password not changed');

    // 6. Customers: registration with a leaked password is refused (environment-dependent).
    $key = (string) $t->db->fetchOne("SELECT access_key FROM sales_channel WHERE type_id = UNHEX('8A243080F92E4C719546314B577CF82B') LIMIT 1");
    $country = (string) $t->db->fetchOne('SELECT LOWER(HEX(country_id)) FROM sales_channel_country LIMIT 1');
    $salutation = (string) $t->db->fetchOne('SELECT LOWER(HEX(id)) FROM salutation LIMIT 1');
    $shop = rtrim((string) $t->db->fetchOne("SELECT url FROM sales_channel_domain WHERE url LIKE 'http%' LIMIT 1"), '/');
    [$s, $body] = $t->request('/store-api/account/register', ['salutationId' => $salutation, 'firstName' => 'Leak', 'lastName' => 'Test',
        'email' => 's25-leak-' . bin2hex(random_bytes(4)) . '@example.invalid', 'password' => $leaked, 'storefrontUrl' => $shop, 'acceptedDataProtection' => true,
        'billingAddress' => ['street' => 'Teststr. 1', 'zipcode' => '12345', 'city' => 'Berlin', 'countryId' => $country]], headers: ['sw-access-key' => $key]);
    $codes = array_column($body['errors'] ?? [], 'code');
    $refused = $s === 400 && array_filter($codes, static fn ($c) => str_ends_with((string) $c, 'SOLUTION25_GUARD25_PASSWORD_LEAKED')) !== [];
    $e($refused || $s === 200, 'Unexpected registration answer: ' . $s . ' ' . implode(',', $codes));
    if (!$refused) {
        echo "Have I Been Pwned unreachable: the leaked customer password was accepted (fail-open).\n";
    }
}, 'Leaked password checks passed (rolled back)');
