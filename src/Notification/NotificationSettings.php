<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Shopware\Core\System\SystemConfig\SystemConfigService;

/** Reads the Notification Center settings (plugin configuration). */
final class NotificationSettings
{
    private const PREFIX = 'Solu1Guard25.config.';

    /** Alert type => config flag. Plugin installation alerts are on by default. */
    public const TYPES = [
        'plugin_install' => 'notifyPluginInstall',
        'plugin_lifecycle' => 'notifyPluginLifecycle',
        'plugin_update' => 'notifyPluginUpdate',
        'plugin_removal' => 'notifyPluginRemoval',
        'admin_change' => 'notifyAdminChanges',
        'config_change' => 'notifyConfigChanges',
        'authentication' => 'notifyAuthentication',
        'advisory' => 'notifyAdvisories',
        'weak_password' => 'notifyWeakPasswords',
        'storefront_login' => 'notifyStorefrontLockouts',
        'scan' => 'notifyScanFindings',
        'shop_change' => 'notifyShopChanges',
    ];

    /** Mirrors config.xml defaults for installations that have not saved the new keys yet. */
    private const DEFAULT_ON = ['plugin_install', 'admin_change', 'config_change', 'advisory', 'weak_password', 'storefront_login', 'scan', 'shop_change'];

    public function __construct(private readonly SystemConfigService $config)
    {
    }

    public function isEnabled(string $type): bool
    {
        $flag = self::TYPES[$type] ?? null;
        if ($flag === null || $this->config->get(self::PREFIX . 'notificationsEnabled') === false) {
            return false;
        }
        $value = $this->config->get(self::PREFIX . $flag);

        return $value === null ? in_array($type, self::DEFAULT_ON, true) : (bool) $value;
    }

    public function ownerNotificationsEnabled(): bool
    {
        return $this->config->get(self::PREFIX . 'notificationsEnabled') !== false
            && $this->config->get(self::PREFIX . 'ownerNotificationsEnabled') !== false;
    }

    public function meetsSeverity(string $severity): bool
    {
        $minimum = $this->config->getString(self::PREFIX . 'notificationMinSeverity') ?: 'low';

        return (Alert::SEVERITIES[$severity] ?? 0) >= (Alert::SEVERITIES[$minimum] ?? 1);
    }

    public function cooldownSeconds(): int
    {
        return max(1, min(1440, $this->config->getInt(self::PREFIX . 'notificationCooldownMinutes') ?: 60)) * 60;
    }

    /** @return list<string> */
    public function extraRecipients(): array
    {
        return self::parseRecipients($this->config->getString(self::PREFIX . 'notificationRecipients'));
    }

    /** @return list<string> */
    public static function parseRecipients(string $value): array
    {
        $list = [];
        foreach (preg_split('/[\s,;]+/', $value) ?: [] as $entry) {
            $entry = strtolower(trim($entry));
            if ($entry !== '' && filter_var($entry, FILTER_VALIDATE_EMAIL) !== false) {
                $list[$entry] = true;
            }
        }

        return array_keys($list);
    }
}
