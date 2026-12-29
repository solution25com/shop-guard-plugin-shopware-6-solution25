<?php declare(strict_types=1);

namespace Solu1Guard25;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Plugin;
use Shopware\Core\Framework\Plugin\Context\ActivateContext;
use Shopware\Core\Framework\Plugin\Context\InstallContext;
use Shopware\Core\Framework\Plugin\Context\UninstallContext;
use Shopware\Core\Framework\Plugin\Context\UpdateContext;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Authentication\TwoFactor\SecretCipher;
use Solu1Guard25\ConfigLock\ConfigLockService;

class Solu1Guard25 extends Plugin
{
    private const PREFIX = 'Solu1Guard25.config.';

    private const TABLES = [
        's25_guard25_session_token',
        's25_guard25_admin_session',
        's25_guard25_scan_issue',
        's25_guard25_scan',
        's25_guard25_file_baseline',
        's25_guard25_threat_cache',
        's25_guard25_license',
        's25_guard25_ip_reputation',
        's25_guard25_password_check',
        's25_guard25_ip_ban',
        's25_guard25_storefront_failure',
        's25_guard25_weak_password',
        's25_guard25_verified_token',
        's25_guard25_verified_session',
        's25_guard25_recovery_code',
        's25_guard25_2fa',
        's25_guard25_login_attempt',
        's25_guard25_audit',
        's25_guard25_setting_snapshot',
        's25_guard25_notification',
        's25_guard25_extension_event',
        's25_guard25_extension',
        's25_guard25_known_ip',
        's25_guard25_admin_activity',
        's25_guard25_integrity_finding',
        's25_guard25_integrity_baseline',
        's25_guard25_admin_login',
        's25_guard25_known_device',
        's25_guard25_password_history',
        's25_guard25_counter',
        's25_guard25_temporary_grant',
        's25_guard25_state',
        's25_guard25_config_lock',
    ];

    public function install(InstallContext $installContext): void
    {
        parent::install($installContext);
        $this->restoreSettings();
    }

    public function postInstall(InstallContext $installContext): void
    {
        parent::postInstall($installContext);
        $this->seedConfigLock();
    }

    public function postUpdate(UpdateContext $updateContext): void
    {
        parent::postUpdate($updateContext);
        $this->seedConfigLock();
    }

    public function activate(ActivateContext $activateContext): void
    {
        parent::activate($activateContext);
        $this->seedConfigLock();
    }

    public function uninstall(UninstallContext $uninstallContext): void
    {
        parent::uninstall($uninstallContext);
        $connection = $this->container->get(Connection::class);
        if ($uninstallContext->keepUserData()) {
            $this->snapshotSettings($connection);

            return;
        }
        $this->deleteSettingsTrusted();
        foreach (self::TABLES as $table) {
            $connection->executeStatement('DROP TABLE IF EXISTS `' . $table . '`');
        }
    }

    private function seedConfigLock(): void
    {
        $connection = $this->container->get(Connection::class);
        if ($this->tableExists($connection, 's25_guard25_config_lock')) {
            ConfigLockService::seedOptIn($connection, (string) $this->container->getParameter('kernel.secret'));
        }
    }

    private function deleteSettingsTrusted(): void
    {
        $config = $this->container->get(SystemConfigService::class);
        $delete = fn () => $config->deletePluginConfiguration($this);
        $this->container->has(\Solu1Guard25\ConfigLock\ConfigLockService::class)
            ? $this->container->get(\Solu1Guard25\ConfigLock\ConfigLockService::class)->runTrusted($delete)
            : $delete();
        $this->container->get(Connection::class)->executeStatement(
            'DELETE FROM system_config WHERE configuration_key LIKE :prefix',
            ['prefix' => addcslashes(self::PREFIX, '%_\\') . '%']
        );
        $config->reset();
    }

    private function snapshotSettings(Connection $connection): void
    {
        if (!$this->tableExists($connection, 's25_guard25_setting_snapshot')) {
            return;
        }
        $connection->transactional(static function (Connection $connection): void {
            $connection->executeStatement('DELETE FROM s25_guard25_setting_snapshot');
            $connection->executeStatement(
                'INSERT INTO s25_guard25_setting_snapshot (configuration_key, configuration_value, created_at)
                 SELECT configuration_key, configuration_value, UTC_TIMESTAMP(3) FROM system_config
                 WHERE configuration_key LIKE :prefix AND sales_channel_id IS NULL',
                ['prefix' => addcslashes(self::PREFIX, '_%') . '%']
            );
        });
    }

    private function restoreSettings(): void
    {
        $connection = $this->container->get(Connection::class);
        if (!$this->tableExists($connection, 's25_guard25_setting_snapshot')) {
            return;
        }
        $rows = $connection->fetchAllKeyValue('SELECT configuration_key, configuration_value FROM s25_guard25_setting_snapshot');
        if ($rows === []) {
            return;
        }
        $config = $this->container->get(SystemConfigService::class);
        $keyUsable = (new SecretCipher((string) $this->container->getParameter('kernel.secret')))->isConfigured();
        $sensitiveCipher = new \Solu1Guard25\Configuration\SensitiveSettingCipher((string) $this->container->getParameter('kernel.secret'));
        foreach ($rows as $key => $json) {
            if (!str_starts_with((string) $key, self::PREFIX)) {
                continue;
            }
            $value = json_decode((string) $json, true)['_value'] ?? null;
            if (\Solu1Guard25\Configuration\SensitiveSettingCipher::isEncrypted($value)) {
                $value = $sensitiveCipher->reveal($value);
                if ($value === null) {
                    continue;
                }
            }
            if ($key === self::PREFIX . 'twoFactorMode' && $value !== 'disabled' && !$keyUsable) {
                continue;
            }
            $restore = static fn () => $config->set((string) $key, $value);
            $this->container->has(\Solu1Guard25\ConfigLock\ConfigLockService::class)
                ? $this->container->get(\Solu1Guard25\ConfigLock\ConfigLockService::class)->runTrusted($restore)
                : $restore();
        }
        $connection->executeStatement('DELETE FROM s25_guard25_setting_snapshot');
    }

    private function tableExists(Connection $connection, string $table): bool
    {
        return (bool) $connection->fetchOne(
            'SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table',
            ['table' => $table]
        );
    }
}
