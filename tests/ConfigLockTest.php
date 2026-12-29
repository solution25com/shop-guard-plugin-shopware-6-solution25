<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Doctrine\DBAL\DriverManager;
use Shopware\Core\Framework\Api\Util\AccessKeyHelper;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\ConfigLock\ConfigLockService;
use Solu1Guard25\ConfigLock\ConfigSchema;
use Solu1Guard25\ConfigLock\ConfigurationLockedException;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    $p = ConfigSchema::PREFIX;
    foreach (['twoFactorMode' => 'disabled', 'sensitiveActions' => false, 'notificationsEnabled' => true,
        'notifyConfigChanges' => true, 'notificationMinSeverity' => 'low', 'authFailedTotpThreshold' => 3, 'automaticScans' => false] as $k => $v) {
        $t->set($k, $v);
    }
    $lock = $t->lock();
    $db->executeStatement('DELETE FROM s25_guard25_config_lock');
    $value = static fn (string $name) => json_decode((string) $db->fetchOne('SELECT configuration_value FROM system_config WHERE configuration_key = :k AND sales_channel_id IS NULL', ['k' => $p . $name]), true)['_value'] ?? null;
    $last = static fn (string $event) => json_decode((string) $db->fetchOne('SELECT context FROM s25_guard25_audit WHERE event = :e ORDER BY id DESC LIMIT 1', ['e' => $event]), true) ?: [];
    $alerts = static fn (string $subjectPart) => (int) $db->fetchOne('SELECT COUNT(DISTINCT dedup_key) FROM s25_guard25_notification WHERE subject LIKE :s', ['s' => '%' . $subjectPart . '%']);
    $config = $t->config;

    $admin = $t->createUser(true);
    [, $auth] = $t->login($admin['username'], $admin['password']);
    $token = $auth['access_token'];

    $state = $lock->state();
    $e($state->mode === 'locked' && $state->source === 'default' && !$state->writable(), 'Missing lock state is not locked by default: ' . json_encode($state->toArray()));
    $secret = (string) $t->kernel->getContainer()->getParameter('kernel.secret');
    $e(ConfigLockService::seedOptIn($db, $secret), 'Opt-in state not written on a fresh install');
    $state = $lock->state();
    $e($state->mode === 'unlocked' && $state->source === 'database' && $state->changedBy === ConfigLockService::INSTALL_ACTOR && $state->expiresAt === null && $state->writable(),
        'Fresh install does not start unlocked: ' . json_encode($state->toArray()));
    $e(str_contains($state->recommendation(), 'solution25:guard25:config:lock'), 'Unlocked state does not recommend switching the lock on');
    $e(!ConfigLockService::seedOptIn($db, $secret), 'Opt-in state written over an existing row');
    $db->executeStatement('DELETE FROM s25_guard25_config_lock');
    $e($lock->state()->mode === 'locked' && $lock->state()->source === 'default', 'Missing row after install is not locked');
    $e(!ConfigLockService::seedOptIn($db, $secret) && $lock->state()->source === 'default', 'Opt-in state written again after the row was deleted');
    $forgetSeed = static fn () => $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => ConfigLockService::OPT_IN_MARKER]);
    $forgetSeed();
    $e(!ConfigLockService::seedOptIn($db, ''), 'Opt-in state written without a secret');
    (new Solu1Guard25\Migration\Migration1766600000ConfigLockOptIn())->update($db);
    $e($lock->state()->mode === 'unlocked' && $lock->state()->source === 'database', 'Update migration does not start unlocked: ' . json_encode($lock->state()->toArray()));
    $db->executeStatement("UPDATE s25_guard25_config_lock SET changed_by = 'attacker' WHERE id = 1");
    $e($lock->state()->mode === 'locked' && $lock->state()->source === 'invalid', 'Tampered opt-in row accepted');
    $db->executeStatement('DELETE FROM s25_guard25_config_lock');
    $forgetSeed();
    $seed = new ReflectionMethod($t->kernel->getBundle('Solu1Guard25'), 'seedConfigLock');
    $seed->invoke($t->kernel->getBundle('Solu1Guard25'));
    $e($lock->state()->mode === 'unlocked' && $lock->state()->changedBy === ConfigLockService::INSTALL_ACTOR, 'Plugin lifecycle does not write the opt-in state');
    $lock->lock('test');
    $seed->invoke($t->kernel->getBundle('Solu1Guard25'));
    (new Solu1Guard25\Migration\Migration1766600000ConfigLockOptIn())->update($db);
    $e($lock->state()->mode === 'locked' && $lock->state()->source === 'database', 'Install/update replaced an explicit lock');
    $forgetSeed();
    $seed->invoke($t->kernel->getBundle('Solu1Guard25'));
    $e($lock->state()->mode === 'locked' && $lock->state()->source === 'database', 'Lifecycle seed replaced an explicit lock');
    $db->executeStatement('DELETE FROM s25_guard25_config_lock');

    [$s, $body] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 50]], $token);
    $e($s === 403 && ($body['errors'][0]['code'] ?? '') === ConfigurationLockedException::CODE, 'Batch write not rejected: ' . $s . json_encode($body));
    $e($value('authFailedTotpThreshold') === 3, 'Rejected batch changed the value');
    $e(($last('configuration.write_rejected')['setting'] ?? '') === 'authFailedTotpThreshold' && ($last('configuration.write_rejected')['actor_id'] ?? '') === $admin['id'], 'Rejection not audited');
    [$s] = $t->request('/api/_action/system-config', [$p . 'authFailedTotpThreshold' => 50], $token);
    $e($s === 403 && $value('authFailedTotpThreshold') === 3, 'Single save not rejected: ' . $s);
    [$s] = $t->request('/api/_action/system-config', [$p . 'automaticScans' => null], $token);
    $e($s === 403, 'Deletion (null) not rejected: ' . $s);
    [$s] = $t->request('/api/_action/system-config?salesChannelId=' . $db->fetchOne('SELECT LOWER(HEX(id)) FROM sales_channel LIMIT 1'), [$p . 'authFailedTotpThreshold' => 50], $token);
    $e($s === 400 && (int) $db->fetchOne('SELECT COUNT(*) FROM system_config WHERE configuration_key = :k AND sales_channel_id IS NOT NULL', ['k' => $p . 'authFailedTotpThreshold']) === 0, 'Sales-channel override not rejected: ' . $s);
    $shopName = $config->get('core.basicInformation.shopName');
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => ['core.basicInformation.shopName' => 's25-mixed-batch', $p . 'authFailedTotpThreshold' => 50]], $token);
    $e($s === 403 && $config->get('core.basicInformation.shopName') === $shopName, 'Mixed batch partially applied: ' . $s);
    [$s] = $t->request('/api/system-config', ['configurationKey' => $p . 'authFailedTotpThreshold', 'configurationValue' => 50], $token);
    $e($s === 403 && $value('authFailedTotpThreshold') === 3, 'DAL entity write not rejected: ' . $s);
    [$s] = $t->request('/api/_action/sync', [['action' => 'upsert', 'entity' => 'system_config', 'payload' => [['configurationKey' => $p . 'authFailedTotpThreshold', 'configurationValue' => 50]]]], $token);
    $e($s >= 400 && $value('authFailedTotpThreshold') === 3, 'Sync write not rejected: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/configuration', ['values' => ['authFailedTotpThreshold' => 50]], $token);
    $e($s === 403 && $value('authFailedTotpThreshold') === 3, 'Security Center save not rejected while locked: ' . $s);
    $shopIds = static fn () => $db->fetchAllKeyValue("SELECT configuration_key, configuration_value FROM system_config WHERE configuration_key IN ('core.app.shopId', 'core.app.shopIdV2')");
    $shopIdsBefore = $shopIds();
    foreach ([
        ['/api/_action/system-config', ['core.app.shopIdV2' => ['id' => 's25forged']]],
        ['/api/_action/system-config/batch', ['null' => ['core.app.shopId' => ['value' => 's25forged']]]],
        ['/api/system-config', ['configurationKey' => 'core.app.shopIdV2', 'configurationValue' => ['id' => 's25forged']]],
        ['/api/_action/sync', [['action' => 'upsert', 'entity' => 'system_config', 'payload' => [['configurationKey' => 'Core.App.ShopId', 'configurationValue' => ['value' => 's25forged']]]]]],
    ] as [$url, $payload]) {
        [$s] = $t->request($url, $payload, $token);
        $e($s >= 400 && $shopIds() === $shopIdsBefore, 'Shop ID write not rejected via ' . $url . ': ' . $s);
    }
    [$s] = $t->request('/api/_action/system-config', [$p . 'configurationLock' => false], $token);
    $e(in_array($s, [400, 403], true) && ($last('config_lock.modification_attempted')['setting'] ?? '') === 'configurationLock', 'Lock modification attempt not refused/audited: ' . $s);
    $e($lock->state()->mode === 'locked', 'Lock changed by an API call');
    $rowCount = static fn () => (int) $db->fetchOne('SELECT COUNT(*) FROM system_config WHERE LOWER(TRIM(configuration_key)) LIKE :p OR LOWER(configuration_key) IN (:a, :b)',
        ['p' => strtolower($p) . '%', 'a' => 'solu1guard25', 'b' => 'solu1guard25.config']);
    $rowsBefore = $rowCount();
    foreach ([' ' . $p . 'authFailedTotpThreshold' => null, $p . 'authFailedTotpThreshold ' => 50, strtolower($p . 'authFailedTotpThreshold') => null, strtoupper($p . 'automaticScans') => false,
        'Solu1Guard25.config' => ['authFailedTotpThreshold' => 50], 'Solu1Guard25.config.' => ['automaticScans' => false], $p . 'authFailedTotpThreshold.nested' => 1] as $key => $val) {
        [$s] = $t->request('/api/_action/system-config', [$key => $val], $token);
        $e($s >= 400 && $s < 500, 'Non-canonical key accepted on single route: ' . json_encode($key) . ' -> ' . $s);
        [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$key => $val]], $token);
        $e($s >= 400 && $s < 500, 'Non-canonical key accepted on batch route: ' . json_encode($key) . ' -> ' . $s);
    }
    foreach (['Solu1Guard25.config', ' ' . $p . 'authFailedTotpThreshold', strtolower($p . 'authFailedTotpThreshold')] as $key) {
        [$s] = $t->request('/api/system-config', ['configurationKey' => $key, 'configurationValue' => ['authFailedTotpThreshold' => 50]], $token);
        $e($s === 403, 'Non-canonical key accepted on DAL route: ' . json_encode($key) . ' -> ' . $s);
        [$s] = $t->request('/api/_action/sync', [['action' => 'upsert', 'entity' => 'system_config', 'payload' => [['configurationKey' => $key, 'configurationValue' => 50]]]], $token);
        $e($s >= 400, 'Non-canonical key accepted on sync: ' . json_encode($key) . ' -> ' . $s);
    }
    foreach (['Sölu1Guard25.config.automaticScans' => null, $p . 'autömaticScans' => null, 'Solu1Guard25.config.notificationCooldownMinütes' => 99,
        'SOLU1GUARD25.CONFIG.AUTOMATICSCANS' => true] as $key => $val) {
        foreach (['/api/_action/system-config' => [$key => $val], '/api/_action/system-config/batch' => ['null' => [$key => $val]]] as $path => $body) {
            [$s] = $t->request($path, $body, $token);
            $e($s === 400, 'Collation alias accepted on ' . $path . ': ' . json_encode($key) . ' -> ' . $s);
        }
    }
    $lock->unlock('test', null); // also refused when unlocked
    [$s] = $t->request('/api/_action/system-config', ['Solu1Guard25.config.auditRetentiönDays' => null], $token);
    $e($s === 400, 'Collation alias accepted while unlocked: ' . $s);
    $lock->lock('test');
    $e($value('authFailedTotpThreshold') === 3 && $value('automaticScans') === false && $rowCount() === $rowsBefore, 'Non-canonical key changed stored rows');
    $integrationId = Uuid::randomBytes();
    $accessKey = AccessKeyHelper::generateAccessKey('integration');
    $secret = AccessKeyHelper::generateSecretAccessKey();
    $db->insert('integration', ['id' => $integrationId, 'label' => 's25-lock-test', 'admin' => 1, 'access_key' => $accessKey,
        'secret_access_key' => password_hash($secret, PASSWORD_BCRYPT), 'created_at' => gmdate('Y-m-d H:i:s')]);
    [, $iauth] = $t->request('/api/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $accessKey, 'client_secret' => $secret]);
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 50]], $iauth['access_token'] ?? 'x');
    $e($s === 403 && $value('authFailedTotpThreshold') === 3, 'Admin integration bypassed the lock: ' . $s);
    $config->set('core.basicInformation.shopName', 's25-unrelated');
    $e($config->get('core.basicInformation.shopName') === 's25-unrelated', 'Unrelated configuration blocked');
    $config->set('core.basicInformation.shopName', $shopName);

    $threw = false;
    try {
        $config->set($p . 'authFailedTotpThreshold', 9);
    } catch (ConfigurationLockedException) {
        $threw = true;
    }
    $e($threw && $value('authFailedTotpThreshold') === 3, 'Untrusted CLI write allowed while locked');
    $lock->runTrusted(static fn () => $config->set($p . 'authFailedTotpThreshold', 4));
    $e($value('authFailedTotpThreshold') === 4, 'Trusted write failed while locked');
    $db->executeStatement('DELETE FROM system_config WHERE configuration_key = :k', ['k' => $p . 'ipRetentionDays']);
    $config->set($p . 'ipRetentionDays', 30);
    $e($value('ipRetentionDays') === 30, 'Installation default refused');
    $db->executeStatement('DELETE FROM system_config WHERE configuration_key = :k', ['k' => $p . 'ipRetentionDays']);
    $threw = false;
    try {
        $config->set($p . 'ipRetentionDays', 1);
    } catch (ConfigurationLockedException) {
        $threw = true;
    }
    $e($threw, 'Non-default value for an unset key allowed while locked');

    $lock->unlock('test', null);
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 5]], $token);
    $e($s === 204 && $value('authFailedTotpThreshold') === 5, 'Unlocked admin write failed: ' . $s);
    $e(str_contains($last('configuration.changed')['result'] ?? '', 'unlocked'), 'Change during unlocked period not marked');
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 500]], $token);
    $e($s === 400 && $value('authFailedTotpThreshold') === 5, 'Validation skipped when unlocked: ' . $s);
    [$s] = $t->request('/api/_action/system-config', [$p . 'automaticScans' => null], $token);
    $e($s === 400 && $value('automaticScans') === false, 'Unlocked deletion of a setting accepted: ' . $s);
    [$s, $body] = $t->request('/api/_action/s25-guard25/configuration', ['values' => ['authFailedTotpThreshold' => 6]], $token);
    $e($s === 200 && $value('authFailedTotpThreshold') === 6 && $body['canEdit'] === true, 'Security Center save failed when unlocked: ' . $s);
    $user = $t->createUser(false, ['system_config:read', 'system_config:update', 's25_guard25:read']);
    [, $uauth] = $t->login($user['username'], $user['password']);
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 7]], $uauth['access_token']);
    $e($s === 403 && $value('authFailedTotpThreshold') === 6, 'Non-admin changed settings while unlocked: ' . $s);
    [$s, $body] = $t->request('/api/_action/s25-guard25/configuration', token: $uauth['access_token'], method: 'GET');
    $e($s === 200 && $body['canEdit'] === false, 'Non-admin sees editable configuration');

    $state = $lock->unlock('test', 1800);
    $e($state->mode === 'temporary' && $state->remainingSeconds() > 1790, 'Temporary unlock wrong: ' . json_encode($state->toArray()));
    $transition = new ReflectionMethod($lock, 'transition');
    $transition->invoke($lock, 'unlocked', gmdate('Y-m-d H:i:s.000', time() - 5), 'test');
    $before = $t->auditCount('config_lock.expired');
    $state = $lock->state();
    $lock->state();
    $e(!$state->writable() && $state->source === 'expired', 'Expired temporary unlock still writable');
    $e($t->auditCount('config_lock.expired') === $before + 1, 'Expiry not recorded exactly once');
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 8]], $token);
    $e($s === 403 && $value('authFailedTotpThreshold') === 6, 'Write accepted after expiry: ' . $s);
    $lock->unlock('test', 600);
    $state = $lock->lock('test');
    $e($state->mode === 'locked' && ($last('config_lock.enabled')['result'] ?? '') === 'temporary unlock cancelled', 'Manual lock did not cancel the temporary unlock');
    foreach (['0m', '25h', '-5m', 'abc', '30', '1441m'] as $bad) {
        $e(ConfigLockService::parseDuration($bad) === null, 'Invalid duration accepted: ' . $bad);
    }
    $e(ConfigLockService::parseDuration('30m') === 1800 && ConfigLockService::parseDuration('2h') === 7200 && ConfigLockService::parseDuration('24h') === 86400, 'Valid durations rejected');

    $lock->unlock('test', null);
    $db->executeStatement("UPDATE s25_guard25_config_lock SET changed_by = 'attacker' WHERE id = 1");
    $state = $lock->state();
    $e(!$state->writable() && $state->source === 'invalid', 'Tampered lock row accepted');
    $e($t->auditCount('config_lock.state_invalid') >= 1, 'Tampering not audited');
    $lock->unlock('test', null);
    $_SERVER[ConfigLockService::ENV] = 'locked';
    $e($lock->state()->source === 'environment' && !$lock->state()->writable(), 'Environment override ignored');
    unset($_SERVER[ConfigLockService::ENV]);
    putenv(ConfigLockService::ENV);
    $e($lock->state()->writable(), 'Environment override not removable');

    $other = DriverManager::getConnection($db->getParams());
    $other->fetchOne("SELECT GET_LOCK('" . ConfigLockService::NAMED_LOCK . "', 0)");
    $started = microtime(true);
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 9]], $token);
    $e($s === 403 && microtime(true) - $started >= 4 && $value('authFailedTotpThreshold') === 6, 'Write did not wait for / fail closed on a held configuration lock: ' . $s);
    $other->fetchOne("SELECT RELEASE_LOCK('" . ConfigLockService::NAMED_LOCK . "')");
    $other->close();
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 9]], $token);
    $e($s === 204 && (string) $db->fetchOne("SELECT IS_USED_LOCK('" . ConfigLockService::NAMED_LOCK . "')") === '', 'Named lock not released after a write: ' . $s);
    $lock->acquireWriteLock();
    $t->kernel->getContainer()->get('event_dispatcher')->dispatch(new Symfony\Component\Messenger\Event\WorkerMessageHandledEvent(new Symfony\Component\Messenger\Envelope(new stdClass()), 'test'));
    $e(!$lock->holdsWriteLock() && (string) $db->fetchOne("SELECT IS_USED_LOCK('" . ConfigLockService::NAMED_LOCK . "')") === '', 'Named lock kept after a worker message');

    [$s, $body] = $t->request('/api/_action/s25-guard25/config-lock', token: $token, method: 'GET');
    $e($s === 200 && in_array($body['integrity']['status'], ['pass', 'unknown'], true), 'Integrity endpoint failed: ' . json_encode($body));
    [, $body] = $t->request('/api/_action/s25-guard25/config-lock', token: $token, method: 'GET');
    $e($body['integrity']['status'] === 'pass', 'Integrity not pass after supported writes: ' . json_encode($body['integrity']));
    $db->executeStatement('UPDATE system_config SET configuration_value = :v WHERE configuration_key = :k AND sales_channel_id IS NULL', ['v' => '{"_value": 100}', 'k' => $p . 'authFailedTotpThreshold']);
    [, $body] = $t->request('/api/_action/s25-guard25/config-lock', token: $token, method: 'GET');
    $e($body['integrity']['status'] === 'failed' && $t->auditCount('configuration.integrity_failed') >= 1, 'Direct database change not detected: ' . json_encode($body['integrity']));
    $e($alerts('Changed Outside Supported Workflows') >= 1, 'Integrity failure not alerted');
    $lock->runTrusted(static fn () => $config->set($p . 'authFailedTotpThreshold', 3));

    $app = new Application($t->kernel);
    $app->setAutoExit(false);
    $cli = static function (string $name, array $input = []) use ($app): array {
        $tester = new CommandTester($app->find($name));
        $code = $tester->execute($input, ['interactive' => false]);

        return [$code, $tester->getDisplay()];
    };
    $lock->lock('test');
    [$code, $setOut] = $cli('solution25:guard25:config:set', ['key' => 'authFailedTotpThreshold', 'value' => '2']);
    $e($code === 0 && $value('authFailedTotpThreshold') === 2, 'CLI set failed while locked: ' . $code . ' ' . $setOut);
    [$code] = $cli('solution25:guard25:config:set', ['key' => 'authFailedTotpThreshold', 'value' => 'many']);
    $e($code === 1 && $value('authFailedTotpThreshold') === 2, 'CLI accepted an invalid value');
    [$code] = $cli('solution25:guard25:config:set', ['key' => 'noSuchKey', 'value' => '1']);
    $e($code === 1, 'CLI accepted an unknown key');
    $t->set('automaticScans', true);
    [$code] = $cli('solution25:guard25:config:set', ['key' => 'automaticScans', 'value' => 'false']);
    $e($code === 2 && $value('automaticScans') === true, 'Weakening change applied without confirmation');
    [$code] = $cli('solution25:guard25:config:set', ['key' => 'automaticScans', 'value' => 'false', '--yes' => true]);
    $e($code === 0 && $value('automaticScans') === false, 'Confirmed weakening change failed');
    $e(($last('configuration.changed')['severity'] ?? '') === 'high' && str_contains($last('configuration.changed')['result'] ?? '', 'trusted CLI'), 'CLI weakening not audited as high/trusted');
    [$code] = $cli('solution25:guard25:config:reset', ['key' => 'authFailedTotpThreshold', '--yes' => true]);
    $e($code === 0 && $value('authFailedTotpThreshold') === 5 && $t->auditCount('configuration.reset') >= 1, 'CLI reset failed');
    [$code, $out] = $cli('solution25:guard25:config:export');
    $export = json_decode($out, true);
    $e($code === 0 && isset($export['settings']['twoFactorMode']) && !preg_grep('/lock$/i', array_keys($export['settings'])), 'Export wrong');
    $file = sys_get_temp_dir() . '/s25-import-' . bin2hex(random_bytes(4)) . '.json';
    file_put_contents($file, json_encode(['settings' => ['auditRetentionDays' => 45, 'authFailedTotpThreshold' => 'x']]));
    [$code] = $cli('solution25:guard25:config:import', ['file' => $file, '--yes' => true]);
    $e($code === 1 && $value('auditRetentionDays') !== 45, 'Invalid import partially applied');
    file_put_contents($file, json_encode(['settings' => ['configLock' => false]]));
    [$code, $out] = $cli('solution25:guard25:config:import', ['file' => $file, '--yes' => true]);
    $e($code === 1 && str_contains($out, 'cannot be imported'), 'Lock import not refused');
    file_put_contents($file, json_encode(['settings' => ['auditRetentionDays' => 45, 'authFailedTotpThreshold' => 4]]));
    [$code] = $cli('solution25:guard25:config:import', ['file' => $file, '--dry-run' => true]);
    $e($code === 0 && $value('auditRetentionDays') !== 45, 'Dry run applied changes');
    [$code] = $cli('solution25:guard25:config:import', ['file' => $file, '--yes' => true]);
    $e($code === 0 && $value('auditRetentionDays') === 45 && $value('authFailedTotpThreshold') === 4 && $t->auditCount('configuration.imported') >= 1, 'Import failed');
    unlink($file);
    [$code] = $cli('solution25:guard25:config:unlock', ['--duration' => 'abc']);
    $e($code === 1 && $lock->state()->mode === 'locked', 'Invalid unlock duration accepted');
    [$code] = $cli('solution25:guard25:config:unlock', ['--duration' => '30m']);
    $e($code === 2 && $lock->state()->mode === 'locked', 'Unlock without confirmation in non-interactive mode');
    [$code, $out] = $cli('solution25:guard25:config:unlock', ['--duration' => '30m', '--yes' => true]);
    $e($code === 0 && $lock->state()->mode === 'temporary' && str_contains($out, 'locks automatically'), 'CLI temporary unlock failed');
    [$code, $out] = $cli('solution25:guard25:config:lock-status', ['--json' => true]);
    $e($code === 0 && json_decode($out, true)['mode'] === 'temporary', 'lock-status wrong');
    [$code, $out] = $cli('solution25:guard25:config:lock');
    $e($code === 0 && str_contains($out, 'ENABLED') && $lock->state()->mode === 'locked', 'CLI lock failed');
    [$code] = $cli('solution25:guard25:config:validate');
    $e($code === 0, 'Validate reports problems on a clean configuration');
    [$code, $out] = $cli('solution25:guard25:config:get', ['key' => 'twoFactorMode']);
    $e($code === 0 && str_contains($out, 'Security impact') && str_contains($out, 'config:set twoFactorMode'), 'get output incomplete');
    [$code, $out] = $cli('solution25:guard25:config:list', ['--json' => true]);
    $e($code === 0 && count(json_decode($out, true)) === count((new ConfigSchema($db))->fields()), 'list incomplete');
    [$code, $out] = $cli('solution25:guard25:audit', ['--event' => 'config_lock.', '--limit' => '5']);
    $e($code === 0 && str_contains($out, 'config_lock.'), 'audit command empty');
    [$code] = $cli('s25:guard25:config:lock-status');
    $e($code === 0, 'Alias missing');

    $lock->unlock('test', null);
    $pluginId = $db->fetchOne("SELECT LOWER(HEX(id)) FROM plugin WHERE name = 'Solu1Guard25'");
    [$s, $body] = $t->request('/api/plugin/' . $pluginId, ['active' => false], $token, 'PATCH');
    $e($s === 403 && ($body['errors'][0]['code'] ?? '') === ConfigurationLockedException::LIFECYCLE_CODE, 'Plugin row deactivation via entity API not blocked: ' . $s . json_encode($body));
    $e((int) $db->fetchOne("SELECT active FROM plugin WHERE name = 'Solu1Guard25'") === 1, 'Plugin row changed');
    [$s] = $t->request('/api/plugin/' . $pluginId, [], $token, 'DELETE');
    $e($s === 403, 'Plugin row deletion not blocked: ' . $s);
    foreach (['deactivate' => 'PUT', 'uninstall' => 'POST', 'remove' => 'POST', 'update' => 'POST', 'download' => 'POST'] as $action => $method) {
        [$s] = $t->request('/api/_action/extension/' . $action . ($action === 'download' ? '' : '/plugin') . '/Solu1Guard25', [], $token, $method);
        $e($s === 403, 'Extension ' . $action . ' not blocked: ' . $s);
    }
    $e(($last('plugin.lifecycle_blocked')['actor_id'] ?? '') === $admin['id'], 'Lifecycle attempt not audited');
    $e($alerts('Attempt to Disable the Security Plugin') >= 1, 'Lifecycle attempt not alerted');
    $pluginRows = (int) $db->fetchOne('SELECT COUNT(*) FROM plugin');
    foreach (['\\Solu1Guard25\\Solu1Guard25', 'solu1guard25\\solu1guard25', 'Some\\Other'] as $class) {
        [$s] = $t->request('/api/plugin', ['name' => 'S25Decoy' . bin2hex(random_bytes(2)), 'baseClass' => $class, 'managedByComposer' => true, 'autoload' => ['psr-4' => []],
            'version' => '1.0.0', 'label' => 'decoy'], $token);
        $e($s === 403, 'Plugin row inserted through the entity API (' . $class . '): ' . $s);
    }
    [$s] = $t->request('/api/_action/sync', [['action' => 'upsert', 'entity' => 'plugin', 'payload' => [['name' => 'S25DecoySync', 'baseClass' => 'Solu1Guard25\\Solu1Guard25',
        'managedByComposer' => true, 'autoload' => ['psr-4' => []], 'version' => '1.0.0', 'label' => 'decoy']]]], $token);
    $e($s >= 400 && (int) $db->fetchOne('SELECT COUNT(*) FROM plugin') === $pluginRows, 'Decoy plugin row created via sync: ' . $s);
    $otherPlugin = $db->fetchOne("SELECT LOWER(HEX(id)) FROM plugin WHERE name <> 'Solu1Guard25' LIMIT 1");
    if ($otherPlugin) {
        [$s] = $t->request('/api/plugin/' . $otherPlugin, ['active' => false], $token, 'PATCH');
        $e($s === 403, 'Generic entity API write to another plugin row allowed: ' . $s);
    }
    $before = $t->auditCount('plugin.lifecycle_blocked');
    [$s] = $t->request('/api/_action/extension/refresh', [], $token);
    $e(in_array($s, [204, 200, 403], true) && $t->auditCount('plugin.lifecycle_blocked') === $before, 'Extension refresh raised a lifecycle alert: ' . $s);
    [$s] = $t->request('/api/_action/extension/remove/plugin/solu1guard25', [], $token);
    $e($s === 403, 'Lower-case technical name bypassed the extension guard: ' . $s);

    $_SERVER['SOLUTION25_GUARD25_ALERT_EMAIL'] = 'soc-' . bin2hex(random_bytes(3)) . '@example.invalid';
    $lastNotification = (int) $db->fetchOne('SELECT COALESCE(MAX(id), 0) FROM s25_guard25_notification');
    $t->set('notificationsEnabled', false);
    $lock->unlock('test', 600);
    $e((int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE id > :last AND (recipient = :r OR channel = 'cloud') AND subject LIKE :s", ['last' => $lastNotification, 'r' => $_SERVER['SOLUTION25_GUARD25_ALERT_EMAIL'], 's' => '%Temporarily Unlocked%']) === 1,
        'Unlock alert suppressed by notification settings or server recipient missing');
    unset($_SERVER['SOLUTION25_GUARD25_ALERT_EMAIL']);
    $t->set('notificationsEnabled', true);
    $lock->lock('test');
    $before = $alerts('Configuration Change Rejected');
    $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 11]], $token);
    $t->request('/api/_action/system-config/batch', ['null' => [$p . 'authFailedTotpThreshold' => 12]], $token);
    $after = $alerts('Configuration Change Rejected');
    $e($after <= max(1, $before + 1), 'Rejection alerts not deduplicated: ' . $before . ' -> ' . $after . ' ' . json_encode($db->fetchAllAssociative(
        'SELECT HEX(dedup_key) k, recipient, created_at, subject FROM s25_guard25_notification WHERE subject LIKE :s', ['s' => '%Configuration Change Rejected%'])));

    [$s, $body] = $t->request('/api/_action/s25-guard25/configuration', token: $token, method: 'GET');
    $fields = array_merge(...array_column($body['categories'], 'fields'));
    $e($s === 200 && $body['lock']['mode'] === 'locked' && $body['canEdit'] === false, 'Configuration endpoint state wrong');
    $e(count($fields) === count((new ConfigSchema($db))->fields()) && !array_filter($fields, static fn ($f) => !$f['documented'] || !$f['description'] || $f['editable']),
        'Undocumented or editable field while locked');
    $e(!array_filter($fields, static fn ($f) => !in_array($f['status'], ['protected', 'disabled', 'warning', 'critical', 'info', 'inactive'], true)), 'Unknown field status');
    $e(!array_filter($fields, static fn ($f) => array_diff($f['features'], \Solu1Guard25\License\Feature::ALL) !== [] || $f['available'] !== true),
        'Setting mapped to an unknown plan feature or unavailable with every feature');
    $t->license(['ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'firewall'], 'basic');
    [$s, $body] = $t->request('/api/_action/s25-guard25/configuration', token: $token, method: 'GET');
    $basicFields = array_column(array_merge(...array_column($body['categories'], 'fields')), null, 'name');
    $e($s === 200 && $basicFields['notifyWeakPasswords']['available'] === false
        && $basicFields['loginThreshold']['available'] === true, 'Feature-mapped setting not reported unavailable on Basic: ' . json_encode($basicFields['notifyWeakPasswords'] ?? null));
    $t->license();
    $none = $t->createUser(false, ['system_config:read']);
    [, $nauth] = $t->login($none['username'], $none['password']);
    [$s] = $t->request('/api/_action/s25-guard25/configuration', token: $nauth['access_token'], method: 'GET');
    $e($s === 403, 'Security Center readable without s25_guard25:read: ' . $s);
}, 'Configuration lock, lifecycle protection and Security Center checks passed (rolled back)');
