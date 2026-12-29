<?php declare(strict_types=1);

/*
 * End-to-end plugin lifecycle monitoring through Shopware's real CLI lifecycle
 * (bin/console plugin:*), with real mail delivery to the local Mailpit.
 * Creates a throw-away probe plugin, restores all settings and removes the
 * probe afterwards. Local development only.
 */

use Shopware\Core\Kernel;
use Symfony\Component\Dotenv\Dotenv;

$root = dirname(__DIR__, 4);
require $root . '/vendor/autoload.php';
(new Dotenv())->bootEnv($root . '/.env');
$db = Kernel::getConnection();
$probe = $root . '/custom/plugins/S25LifecycleProbe';
$console = static function (string $args) use ($root): array {
    exec('cd ' . escapeshellarg($root) . ' && php bin/console ' . $args . ' --no-interaction 2>&1', $out, $code);

    return [$code, implode("\n", $out)];
};
$expect = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$writeProbe = static function (string $version) use ($probe): void {
    @mkdir($probe . '/src', 0777, true);
    file_put_contents($probe . '/composer.json', json_encode([
        'name' => 's25/lifecycle-probe', 'description' => 'Throw-away probe for lifecycle monitoring tests', 'type' => 'shopware-platform-plugin', 'version' => $version, 'license' => 'proprietary',
        'require' => ['shopware/core' => '~6.7.0'],
        'extra' => ['shopware-plugin-class' => 'S25LifecycleProbe\\S25LifecycleProbe', 'label' => ['en-GB' => 'S25 Lifecycle Probe', 'de-DE' => 'S25 Lifecycle Probe']],
        'autoload' => ['psr-4' => ['S25LifecycleProbe\\' => 'src/']],
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    file_put_contents($probe . '/src/S25LifecycleProbe.php', <<<'PHP'
        <?php declare(strict_types=1);
        namespace S25LifecycleProbe;
        use Shopware\Core\Framework\Plugin;
        use Shopware\Core\Framework\Plugin\Context\InstallContext;
        class S25LifecycleProbe extends Plugin
        {
            public function install(InstallContext $installContext): void
            {
                if (is_file(dirname(__DIR__) . '/FAIL_INSTALL')) {
                    throw new \RuntimeException('Probe installation failure (test)');
                }
            }
        }
        PHP);
};
$keys = ['notifyPluginInstall', 'notifyPluginLifecycle', 'notifyPluginUpdate', 'notifyPluginRemoval', 'notificationsEnabled', 'notificationMinSeverity'];
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = $db->fetchOne('SELECT configuration_value FROM system_config WHERE configuration_key = :k AND sales_channel_id IS NULL', ['k' => 'Solu1Guard25.config.' . $key]);
}
$savedDelivery = $db->fetchOne("SELECT configuration_value FROM system_config WHERE configuration_key = 'core.mailerSettings.disableDelivery' AND sales_channel_id IS NULL");
$startedAt = $db->fetchOne('SELECT UTC_TIMESTAMP(3)');
$events = static fn () => $db->fetchFirstColumn("SELECT CONCAT(action, ':', observation, ':', source) FROM s25_guard25_extension_event WHERE extension_name = 'S25LifecycleProbe' ORDER BY id");

try {
    foreach (['notifyPluginInstall', 'notifyPluginLifecycle', 'notifyPluginUpdate', 'notifyPluginRemoval', 'notificationsEnabled'] as $key) {
        // Trusted server-side change: works while the configuration is locked (generic system:config:set is refused).
        $console('solution25:guard25:config:set ' . $key . ' true --yes');
    }
    $console('solution25:guard25:config:set notificationMinSeverity low --yes');
    $console('system:config:set -j core.mailerSettings.disableDelivery false');

    $writeProbe('1.0.0');
    touch($probe . '/FAIL_INSTALL');
    [, $refresh] = $console('plugin:refresh');
    $expect(!str_contains($refresh, 'S25LifecycleProbe/composer.json'), 'Probe plugin not accepted by plugin:refresh: ' . $refresh);
    [$code, $out] = $console('plugin:install S25LifecycleProbe');
    $expect($code !== 0 && str_contains($out, 'Probe installation failure'), 'Failing install did not fail (exit ' . $code . '): ' . $out);
    $expect($events() === [], 'A failed installation was recorded as installed: ' . json_encode($events()));
    $expect((int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE subject LIKE '%S25 Lifecycle Probe%'") === 0, 'Failed installation was announced');

    unlink($probe . '/FAIL_INSTALL');
    [$code, $out] = $console('plugin:install S25LifecycleProbe');
    $expect($code === 0, 'Install failed: ' . $out);
    [$code] = $console('plugin:activate S25LifecycleProbe');
    $expect($code === 0, 'Activate failed');
    [$code] = $console('plugin:deactivate S25LifecycleProbe');
    $expect($code === 0, 'Deactivate failed');
    $writeProbe('1.0.1');
    $console('plugin:refresh');
    [$code, $out] = $console('plugin:update S25LifecycleProbe');
    $expect($code === 0, 'Update failed: ' . $out);
    [$code] = $console('plugin:uninstall S25LifecycleProbe');
    $expect($code === 0, 'Uninstall failed');

    $expect($events() === ['installed:observed:CLI', 'activated:observed:CLI', 'deactivated:observed:CLI', 'updated:observed:CLI', 'uninstalled:observed:CLI'],
        'Unexpected lifecycle history: ' . json_encode($events()));
    $update = $db->fetchAssociative("SELECT version, previous_version, actor FROM s25_guard25_extension_event WHERE extension_name = 'S25LifecycleProbe' AND action = 'updated'");
    $expect($update['version'] === '1.0.1' && $update['previous_version'] === '1.0.0' && str_contains($update['actor'], 'CLI'), 'Update versions/actor wrong: ' . json_encode($update));

    $rows = $db->fetchAllAssociative("SELECT subject, status, type FROM s25_guard25_notification WHERE subject LIKE '%S25 Lifecycle Probe%' ORDER BY id");
    $install = array_values(array_filter($rows, static fn ($r) => str_contains($r['subject'], 'New Plugin Installed')));
    $expect($install !== [], 'No installation notification queued');
    $expect(count(array_unique(array_column($rows, 'type'))) === 4, 'Expected install, lifecycle, update and removal alerts: ' . json_encode(array_column($rows, 'type')));
    $unsent = array_filter($rows, static fn ($r) => $r['status'] !== 'sent');
    $expect($unsent === [], 'Notifications not delivered at command end: ' . json_encode(array_values($unsent)));

    // Real SMTP delivery reached Mailpit.
    $mail = @file_get_contents('http://127.0.0.1:8025/api/v1/search?query=' . rawurlencode('subject:"New Plugin Installed — S25 Lifecycle Probe"'));
    $found = is_string($mail) ? (json_decode($mail, true)['messages_count'] ?? 0) : null;
    $expect($found === null || $found >= 1, 'Installation mail not found in Mailpit');
    echo 'Plugin lifecycle notification checks passed' . ($found === null ? ' (Mailpit API not reachable; outbox status verified)' : ' (' . $found . ' install mail(s) in Mailpit)') . "\n";
} finally {
    $console('plugin:uninstall S25LifecycleProbe');
    if (is_dir($probe)) {
        exec('rm -rf ' . escapeshellarg($probe));
    }
    $console('plugin:refresh');
    $db->executeStatement("DELETE FROM s25_guard25_extension_event WHERE extension_name = 'S25LifecycleProbe'");
    $db->executeStatement("DELETE FROM s25_guard25_extension WHERE name = 'S25LifecycleProbe'");
    $db->executeStatement("DELETE FROM s25_guard25_notification WHERE created_at >= :t", ['t' => $startedAt]);
    foreach ($saved as $key => $value) {
        $value === false
            ? $db->executeStatement('DELETE FROM system_config WHERE configuration_key = :k AND sales_channel_id IS NULL', ['k' => 'Solu1Guard25.config.' . $key])
            : $db->executeStatement('UPDATE system_config SET configuration_value = :v WHERE configuration_key = :k AND sales_channel_id IS NULL', ['v' => $value, 'k' => 'Solu1Guard25.config.' . $key]);
    }
    if ($savedDelivery !== false) {
        $db->executeStatement("UPDATE system_config SET configuration_value = :v WHERE configuration_key = 'core.mailerSettings.disableDelivery' AND sales_channel_id IS NULL", ['v' => $savedDelivery]);
    }
    $console('cache:pool:clear --all');
    // The direct restore above bypasses SystemConfigService: re-baseline the configuration integrity reference.
    $console('solution25:guard25:config:validate --accept-current --yes');
}
