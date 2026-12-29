<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Scanner\CredentialHygieneService;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    foreach (['twoFactorMode' => 'disabled', 'sensitiveActions' => false, 'notificationsEnabled' => true, 'notifyAdminChanges' => false,
        'ownerNotificationsEnabled' => true, 'notificationMinSeverity' => 'low'] as $k => $v) {
        $t->set($k, $v);
    }
    $rowsFor = static fn (string $email) => (int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_notification WHERE recipient = :r', ['r' => strtolower($email)]);
    $admin = $t->createUser(true);
    $owner = $t->createUser(false);
    $ownerEmail = strtolower($owner['username'] . '@example.invalid');
    [, $verified] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified', 'username' => $admin['username'], 'password' => $admin['password']]);
    $token = $verified['access_token'];
    [$s] = $t->request('/api/user/' . $owner['id'], ['password' => 'N3w-Passw0rd-' . bin2hex(random_bytes(4))], $token, 'PATCH');
    $e($s === 204, 'Password change failed: ' . $s);
    $e($rowsFor($ownerEmail) === 1, 'Owner was not told about the password change');
    $e($rowsFor(strtolower($admin['username'] . '@example.invalid')) === 0, 'Admins mailed although admin-change alerts are off');
    $body = (string) $db->fetchOne('SELECT body_text FROM s25_guard25_notification WHERE recipient = :r', ['r' => $ownerEmail]);
    $e(!str_contains($body, 'N3w-Passw0rd'), 'Password leaked into the owner mail');

    $newEmail = 'moved-' . $owner['id'] . '@example.invalid';
    [$s] = $t->request('/api/user/' . $owner['id'], ['email' => $newEmail], $token, 'PATCH');
    $e($s === 204, 'Email change failed: ' . $s);
    $e($rowsFor($ownerEmail) === 2 && $rowsFor($newEmail) === 1, 'Old and new address not both told about the email change');
    $e(!str_contains((string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'admin.user_email_changed' ORDER BY id DESC LIMIT 1"), $ownerEmail), 'Previous email persisted in the audit log');

    $t->set('ownerNotificationsEnabled', false);
    $t->request('/api/user/' . $owner['id'], ['password' => 'An0ther-Passw0rd-' . bin2hex(random_bytes(4))], $token, 'PATCH');
    $e($rowsFor($newEmail) === 1, 'Owner mailed although owner notifications are off');
    $t->set('ownerNotificationsEnabled', true);

    $db->update('user', ['active' => 0], ['id' => Uuid::fromHexToBytes($owner['id'])]);
    $t->request('/api/user/' . $owner['id'], ['email' => 'inactive-' . $owner['id'] . '@example.invalid'], $token, 'PATCH');
    $e($rowsFor($newEmail) === 1 && $rowsFor('inactive-' . $owner['id'] . '@example.invalid') === 0, 'Inactive owner was mailed');

    $stale = Uuid::randomBytes();
    $db->insert('integration', ['id' => $stale, 'label' => 's25-stale-integration', 'admin' => 1, 'access_key' => Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateAccessKey('integration'),
        'secret_access_key' => 'x', 'created_at' => gmdate('Y-m-d H:i:s', time() - 400 * 86400)]);
    $fresh = Uuid::randomBytes();
    $db->insert('integration', ['id' => $fresh, 'label' => 's25-fresh-integration', 'admin' => 0, 'access_key' => Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateAccessKey('integration'),
        'secret_access_key' => 'x', 'created_at' => gmdate('Y-m-d H:i:s'), 'last_usage_at' => gmdate('Y-m-d H:i:s')]);
    $t->set('credentialUnusedDays', 90);
    $t->set('credentialMaxAgeDays', 365);
    $items = array_column((new CredentialHygieneService($db, $t->config))->review()['items'], null, 'name');
    $staleItem = $items['s25-stale-integration'] ?? null;
    $e($staleItem !== null && in_array('never used', $staleItem['reasons'], true) && in_array('administrator rights', $staleItem['reasons'], true)
        && in_array('older than 365 days', $staleItem['reasons'], true), 'Stale integration not reported correctly: ' . json_encode($staleItem));
    $e(!isset($items['s25-fresh-integration']), 'Fresh integration reported');
}, 'Owner notification and credential review checks passed (rolled back)');
