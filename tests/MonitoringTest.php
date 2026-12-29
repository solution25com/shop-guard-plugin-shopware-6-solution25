<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $t->lock()->unlock('kernel test (rolled back)', null); // covers Unlocked Mode behaviour
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    foreach (['twoFactorMode' => 'disabled', 'sensitiveActions' => false, 'notifyConfigChanges' => true, 'notifyAdminChanges' => true, 'notifyAuthentication' => true, 'automaticScans' => true] as $k => $v) {
        $t->set($k, $v);
    }
    $count = static fn (string $event) => (int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_audit WHERE event = :e', ['e' => $event]);
    $context = static fn (string $event) => json_decode((string) $db->fetchOne('SELECT context FROM s25_guard25_audit WHERE event = :e ORDER BY id DESC LIMIT 1', ['e' => $event]), true);

    $admin = $t->createUser(true);
    $staff = $t->createUser(false);
    [, $auth] = $t->login($admin['username'], $admin['password'], '203.0.113.10');
    [, $verified] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified', 'username' => $admin['username'], 'password' => $admin['password']], ip: '203.0.113.10');
    $token = $verified['access_token'];

    // --- Administrator and privilege monitoring (real Admin API writes) ---
    $roleId = Uuid::randomHex();
    [$s] = $t->request('/api/acl-role', ['id' => $roleId, 'name' => 's25-test-role', 'privileges' => ['product:read']], $token);
    $e($s === 204, 'Role creation failed: ' . $s);
    $e($count('admin.role_created') >= 1, 'Role creation not audited');
    [$s] = $t->request('/api/acl-role/' . $roleId, ['privileges' => ['product:read', 'user:update', 'user:read']], $token, 'PATCH');
    $e($s === 204, 'Role update failed: ' . $s);
    $c = $context('admin.role_privileges_changed');
    $e(($c['severity'] ?? '') === 'high' && str_contains($c['changes'] ?? '', 'Added: user:update, user:read') && ($c['role'] ?? '') === 's25-test-role', 'Privilege elevation not audited correctly: ' . json_encode($c));
    $before = $count('admin.role_privileges_changed');
    [$s] = $t->request('/api/acl-role/' . $roleId, ['privileges' => ['product:read', 'user:update', 'user:read']], $token, 'PATCH');
    $e($count('admin.role_privileges_changed') === $before, 'Unchanged privileges audited (duplicate)');

    [$s] = $t->request('/api/_action/sync', [['action' => 'upsert', 'entity' => 'acl_user_role', 'payload' => [['userId' => $staff['id'], 'aclRoleId' => $roleId]]]], $token);
    $e($s === 200, 'Role assignment failed: ' . $s);
    $c = $context('admin.role_assigned');
    $e(($c['role'] ?? '') === 's25-test-role' && str_contains($c['target'] ?? '', $staff['username']), 'Role assignment not audited: ' . json_encode($c));

    [$s] = $t->request('/api/user/' . $staff['id'], ['active' => false, 'email' => 'changed-' . $staff['id'] . '@example.invalid'], $token, 'PATCH');
    $e($s === 204, 'User update failed: ' . $s);
    $e($count('admin.user_deactivated') >= 1, 'Deactivation not audited');
    $c = $context('admin.user_email_changed');
    $e(($c['severity'] ?? '') === 'high' && str_starts_with($c['new_value'] ?? '', 'c') && str_contains($c['new_value'] ?? '', '*') && !str_contains($c['new_value'] ?? '', 'changed-'), 'Email change not masked: ' . json_encode($c));
    $e(($c['actor_id'] ?? '') === $admin['id'] && ($c['source'] ?? '') === 'Administration', 'Actor not recorded for user change');

    // Failed write: nothing audited (events only after a successful commit).
    $before = $count('admin.user_created');
    [$s] = $t->request('/api/user', ['username' => 's25-broken'], $token);
    $e($s >= 400 && $count('admin.user_created') === $before, 'Failed user creation was audited');

    // Credentials that bypass 2FA are monitored (review round 2).
    $integrationId = Uuid::randomHex();
    [$s] = $t->request('/api/integration', ['id' => $integrationId, 'label' => 's25-test-integration', 'accessKey' => Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateAccessKey('integration'),
        'secretAccessKey' => Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateSecretAccessKey(), 'admin' => true], $token);
    $e($s === 204, 'Integration creation failed: ' . $s);
    $e($count('admin.integration_created') + $count('admin.integration_promoted') >= 1, 'Admin integration creation not audited');
    $c = $context('admin.integration_promoted') ?? $context('admin.integration_created');
    $e(in_array($c['severity'] ?? '', ['critical', 'high'], true) && ($c['target'] ?? '') === 's25-test-integration', 'Integration audit wrong: ' . json_encode($c));
    [$s] = $t->request('/api/user-access-key', ['userId' => $admin['id'], 'accessKey' => Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateAccessKey('user'),
        'secretAccessKey' => Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateSecretAccessKey()], $token);
    $e($s === 204, 'Access key creation failed: ' . $s);
    $c = $context('admin.access_key_created');
    $e(($c['severity'] ?? '') === 'high' && str_contains($c['target'] ?? '', $admin['username']) && !str_contains(json_encode($c), 'SWUA'), 'Access key audit wrong or leaks the key: ' . json_encode($c));

    $policy = new Solu1Guard25\Notification\AlertPolicy(
        new Solu1Guard25\Notification\NotificationService($db, new Solu1Guard25\Notification\NotificationSettings($t->config),
            new Solu1Guard25\Notification\RecipientResolver($db, new Solu1Guard25\Notification\NotificationSettings($t->config)), $t->config, 'test'),
        $t->config, $db);
    $rec = static fn (string $event, array $ctx) => new Solu1Guard25\Audit\SecurityEventRecorded($event, 'info', $ctx, random_int(1, PHP_INT_MAX));
    $e($policy->map($rec('admin.access_key_created', ['target' => 'x', 'severity' => 'high']))?->type === 'admin_change', 'Access key alert missing');

    // --- Security configuration alerts ---
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => ['Solu1Guard25.config.automaticScans' => false, 'Solu1Guard25.config.notificationCooldownMinutes' => 30]], $token);
    $e($s === 204, 'Config change failed: ' . $s);
    $changes = $db->fetchAllAssociative("SELECT context FROM s25_guard25_audit WHERE event = 'configuration.changed' ORDER BY id DESC LIMIT 2");
    $bySetting = [];
    foreach ($changes as $row) {
        $ctx = json_decode((string) $row['context'], true);
        $bySetting[$ctx['setting']] = $ctx;
    }
    $p = $bySetting['Solu1Guard25.config.automaticScans'] ?? [];
    $e(($p['severity'] ?? '') === 'high' && ($p['old_value'] ?? '') === 'on' && ($p['new_value'] ?? '') === 'off', 'Protection reduction not high severity: ' . json_encode($p));
    $n = $bySetting['Solu1Guard25.config.notificationCooldownMinutes'] ?? [];
    $e(($n['new_value'] ?? '') === '30', 'Second setting of the batch not audited: ' . json_encode($n));
    $e((int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'config_change' AND severity = 'high'") > 0, 'No alert for weakened protection');
    $before = $count('configuration.changed');
    $t->request('/api/_action/system-config/batch', ['null' => ['Solu1Guard25.config.automaticScans' => false]], $token);
    $e($count('configuration.changed') === $before, 'Unchanged setting audited');
    $t->set('offsiteLogEnabled', true);
    $t->request('/api/_action/system-config/batch', ['null' => ['Solu1Guard25.config.offsiteLogEnabled' => false]], $token);
    $o = json_decode((string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'configuration.changed' ORDER BY id DESC LIMIT 1"), true);
    $e(($o['setting'] ?? '') === 'Solu1Guard25.config.offsiteLogEnabled' && ($o['severity'] ?? '') === 'high' && ($o['old_value'] ?? '') === 'on' && ($o['new_value'] ?? '') === 'off', 'Off-site log switch-off audited without old/new values: ' . json_encode($o));
    // Entity/sync API writes bypass validation and audit: rejected even for administrators (review finding).
    $rowId = $db->fetchOne("SELECT LOWER(HEX(id)) FROM system_config WHERE configuration_key = 'Solu1Guard25.config.automaticScans' AND sales_channel_id IS NULL");
    [$s] = $t->request('/api/system-config/' . $rowId, ['configurationValue' => ['_value' => true]], $auth['access_token'], 'PATCH');
    $e($s === 403, 'Admin changed a security setting through the entity API: ' . $s);
    [$s] = $t->request('/api/_action/sync', [['action' => 'upsert', 'entity' => 'system_config', 'payload' => [['id' => $rowId, 'configurationValue' => ['_value' => true]]]]], $auth['access_token']);
    $e($s !== 200 && $t->config->get('Solu1Guard25.config.automaticScans') === false, 'Admin changed a security setting through the sync API: ' . $s);
    // Unicode-escaped key is still recognised as a security setting by the gate.
    $gate = new Solu1Guard25\Authentication\TwoFactor\AdminApiTwoFactorGate(
        new Solu1Guard25\Authentication\TwoFactor\TwoFactorStore($db, new Solu1Guard25\Authentication\TwoFactor\SecretCipher(), new Solu1Guard25\Authentication\TwoFactor\Totp(), new Solu1Guard25\Authentication\TwoFactor\RecoveryCodes()), $t->config, $t->kernel->getContainer()->get(Solu1Guard25\License\Entitlements::class));
    $escaped = Symfony\Component\HttpFoundation\Request::create('/api/_action/system-config/batch', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"null":{"\\u0053olu1Guard25.config.twoFactorMode":"disabled"}}');
    $escaped->request->replace(json_decode((string) $escaped->getContent(), true));
    $e($gate->isSensitive($escaped), 'Unicode-escaped security key not treated as sensitive');

    $t->login($admin['username'], $admin['password'], '203.0.113.10');
    $e($count('admin_login.new_ip') === 0, 'Known IP flagged as new');
    $t->login($admin['username'], $admin['password'], '198.18.0.77');
    $c = $context('admin_login.new_ip');
    $e(($c['target'] ?? '') === $admin['username'] && ($c['client_ip'] ?? '') === '198.18.0.77', 'New IP not detected: ' . json_encode($c));
    $e(!str_contains((string) $db->fetchOne('SELECT GROUP_CONCAT(HEX(ip_hash)) FROM s25_guard25_known_ip'), bin2hex('198.18.0.77')), 'IP stored in clear');
}, 'Monitoring checks passed (rolled back)');
