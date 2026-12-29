<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Authentication\TwoFactor\Totp;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $t->lock()->unlock('kernel test (rolled back)', null); // these checks cover Unlocked Mode behaviour
    $e = KernelTestHelper::expect(...);
    $t->set('twoFactorMode', 'optional');
    $t->set('automaticScans', false);

    $admin = $t->createUser(true);
    // Broad non-admin: may edit users and system config, but is not an administrator.
    $editor = $t->createUser(false, ['user:read', 'user:update', 'system_config:read', 'system_config:update', 'system_config:create', 'system_config:delete', 'acl_role:read']);
    $plain = $t->createUser(false, ['product:read']);

    // Admin enrolls (optional mode).
    [, $adminAuth] = $t->login($admin['username'], $admin['password']);
    [$s, $enrollment] = $t->request('/api/_action/s25-guard25/2fa/enroll', token: $adminAuth['access_token']);
    $e($s === 201, 'Admin enrollment failed: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/confirm', ['code' => (new Totp())->code($enrollment['secret'], time())], $adminAuth['access_token']);
    $e($s === 200, 'Admin confirmation failed: ' . $s);

    // Editor enrolls too, so reset reauthentication is possible.
    [, $editorAuth] = $t->login($editor['username'], $editor['password']);
    [$s, $editorEnrollment] = $t->request('/api/_action/s25-guard25/2fa/enroll', token: $editorAuth['access_token']);
    $e($s === 201, 'Editor enrollment failed: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/confirm', ['code' => (new Totp())->code($editorEnrollment['secret'], time())], $editorAuth['access_token']);
    $e($s === 200, 'Editor confirmation failed: ' . $s);
    // Next TOTP step for reauthentication (the confirm consumed the current one).
    $nextCode = (new Totp())->code($editorEnrollment['secret'], time() + 30);

    // Privilege escalation: non-admin cannot weaken an administrator's 2FA.
    [$s, $b] = $t->request('/api/_action/s25-guard25/2fa/reset/' . $admin['id'], ['code' => $nextCode], $editorAuth['access_token']);
    $e($s === 403 && ($b['error'] ?? null) === 'insufficient_privileges', 'Non-admin reset an administrator: ' . $s);
    $e($t->db->fetchOne('SELECT enabled FROM s25_guard25_2fa WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($admin['id'])]) == 1, 'Admin factor was removed');
    $e($t->auditCount('two_factor.admin_reset_denied') === 1, 'Denied reset not audited');

    [, $plainAuth] = $t->login($plain['username'], $plain['password']);
    [$s] = $t->request('/api/_action/s25-guard25/2fa/reset/' . $editor['id'], ['code' => '000000'], $plainAuth['access_token']);
    $e($s === 403, 'User without user:update reached reset: ' . $s);
    foreach (['audit', 'locks', 'notifications', 'scan/status', 'scan/issues', 'configuration'] as $path) {
        [$s] = $t->request('/api/_action/s25-guard25/' . $path, token: $plainAuth['access_token'], method: 'GET');
        $e($s === 403, "Unauthorized $path access: $s");
    }
    foreach (['lock/remove', 'scan/start', 'notifications/test'] as $path) {
        [$s] = $t->request('/api/_action/s25-guard25/' . $path, [], $plainAuth['access_token']);
        $e($s === 403, "Unauthorized $path action: $s");
    }

    // Non-admin with system_config rights cannot change security settings, via either API.
    $current = $t->config->getBool('Solu1Guard25.config.automaticScans');
    [$s, $body] = $t->request('/api/_action/system-config/batch', ['null' => ['Solu1Guard25.config.automaticScans' => !$current]], $editorAuth['access_token']);
    $e($s === 403 && str_contains(json_encode($body), 'Only administrators'), 'Non-admin changed security config via settings API: ' . $s . json_encode($body));
    $rowId = $t->db->fetchOne("SELECT LOWER(HEX(id)) FROM system_config WHERE configuration_key = 'Solu1Guard25.config.automaticScans' AND sales_channel_id IS NULL");
    $e(is_string($rowId), 'Config row missing');
    [$s, $body] = $t->request('/api/system-config/' . $rowId, ['configurationValue' => ['_value' => !$current]], $editorAuth['access_token'], 'PATCH');
    $e($s === 403 && str_contains(json_encode($body), 'Only administrators'), 'Non-admin changed security config via entity API: ' . $s . json_encode($body));
    // Renaming or deleting the plugin row would remove the setting entirely (review round 2).
    [$s] = $t->request('/api/system-config/' . $rowId, ['configurationKey' => 'core.renamedByAttacker'], $editorAuth['access_token'], 'PATCH');
    $e($s === 403, 'Non-admin renamed a security setting: ' . $s);
    [$s] = $t->request('/api/system-config/' . $rowId, [], $editorAuth['access_token'], 'DELETE');
    $e($s === 403, 'Non-admin deleted a security setting: ' . $s);
    [$s] = $t->request('/api/system-config/' . $rowId, ['configurationKey' => 'core.renamedByAdmin'], $adminAuth['access_token'], 'PATCH');
    $e($s === 403, 'Admin renamed a security setting through the entity API: ' . $s);
    $e($t->db->fetchOne("SELECT 1 FROM system_config WHERE configuration_key = 'Solu1Guard25.config.automaticScans' AND sales_channel_id IS NULL") !== false, 'Security setting row disappeared');
    [$s] = $t->request('/api/_action/sync', [['action' => 'upsert', 'entity' => 'system_config', 'payload' => [['configurationKey' => 'Solu1Guard25.config.twoFactorMode', 'configurationValue' => ['_value' => 'disabled']]]]], $editorAuth['access_token']);
    $e($s !== 200 || $t->config->getString('Solu1Guard25.config.twoFactorMode') === 'optional', 'Non-admin changed security config via sync API');
    $e($t->config->getBool('Solu1Guard25.config.automaticScans') === $current, 'Security config value changed');
    // Unrelated settings still work for the editor.
    [$s, $body] = $t->request('/api/_action/system-config/batch', ['null' => ['core.basicInformation.shopName' => $t->config->getString('core.basicInformation.shopName')]], $editorAuth['access_token']);
    $e($s === 204, 'Unrelated settings blocked for editor: ' . $s . json_encode($body));

    // Config audit records the actor; admin token is freshly verified by confirm.
    // Register the setting for restore *before* the request changes it.
    $t->set('notificationCooldownMinutes', $t->config->getInt('Solu1Guard25.config.notificationCooldownMinutes') ?: 60);
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => ['Solu1Guard25.config.notificationCooldownMinutes' => 45]], $adminAuth['access_token']);
    $e($s === 204, 'Admin config change failed: ' . $s);
    $context = json_decode((string) $t->db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'configuration.changed' ORDER BY id DESC LIMIT 1"), true);
    $e(($context['actor_id'] ?? null) === $admin['id'] && ($context['setting'] ?? null) === 'Solu1Guard25.config.notificationCooldownMinutes', 'Config audit missing actor: ' . json_encode($context));

    // IDOR: self-service routes act only on the caller; status shows the caller.
    [$s, $status] = $t->request('/api/_action/s25-guard25/2fa/status', token: $plainAuth['access_token'], method: 'GET');
    $e($s === 200 && $status['enrolled'] === false, 'Status leaked another user');

    // Admin may reset a non-admin; reset invalidates sessions.
    [$s] = $t->request('/api/_action/s25-guard25/2fa/reset/' . $editor['id'], ['code' => (new Totp())->code($enrollment['secret'], time() + 30)], $adminAuth['access_token']);
    $e($s === 200, 'Admin reset of non-admin failed: ' . $s);
    $e($t->db->fetchOne('SELECT COUNT(*) FROM s25_guard25_verified_token WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($editor['id'])]) == 0, 'Reset left trusted tokens');
    $e($t->auditCount('two_factor.admin_reset') === 1, 'Admin reset not audited');
}, 'Non-admin authorization checks passed (rolled back)');
