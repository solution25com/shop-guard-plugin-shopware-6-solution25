<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Doctrine\DBAL\Connection;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Audit\SecurityEventRecorded;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * The single mapping from recorded security events to email alerts.
 * One-off events are deduplicated per audit row; repeating signals (locks,
 * new IPs, failed codes) per subject and cooldown window.
 */
final class AlertPolicy implements EventSubscriberInterface
{
    private const EXTENSION_TYPES = [
        'installed' => 'plugin_install', 'activated' => 'plugin_lifecycle', 'deactivated' => 'plugin_lifecycle',
        'updated' => 'plugin_update', 'uninstalled' => 'plugin_removal',
    ];

    private const ADMIN_TITLES = [
        'admin.user_created' => 'Administration User Created',
        'admin.user_deleted' => 'Administration User Deleted',
        'admin.user_promoted' => 'User Promoted to Administrator',
        'admin.user_demoted' => 'Administrator Role Removed',
        'admin.user_activated' => 'Administration User Activated',
        'admin.user_deactivated' => 'Administration User Deactivated',
        'admin.user_email_changed' => 'Administration User Email Changed',
        'admin.user_password_changed' => 'Administration User Password Changed',
        'admin.role_assigned' => 'Administrator Permissions Changed',
        'admin.role_removed' => 'Administrator Permissions Changed',
        'admin.role_created' => 'Administration Role Created',
        'admin.role_deleted' => 'Administration Role Deleted',
        'admin.role_privileges_changed' => 'Administrator Permissions Changed',
        'admin.integration_created' => 'API Integration Created',
        'admin.integration_deleted' => 'API Integration Deleted',
        'admin.integration_promoted' => 'API Integration Granted Administrator Rights',
        'admin.integration_role_assigned' => 'API Integration Permissions Changed',
        'admin.integration_role_removed' => 'API Integration Permissions Changed',
        'admin.access_key_created' => 'Personal API Key Created',
        'admin.access_key_deleted' => 'Personal API Key Deleted',
        'two_factor.admin_reset' => 'Two-Factor Authentication Reset',
        'two_factor.cli_reset' => 'Two-Factor Authentication Reset (CLI)',
        'two_factor.disabled' => 'Two-Factor Authentication Disabled',
    ];

    public function __construct(
        private readonly NotificationService $notifications,
        private readonly SystemConfigService $config,
        private readonly Connection $connection,
        private readonly ?Entitlements $entitlements = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [SecurityEventRecorded::class => 'onRecorded'];
    }

    /** Changes to these settings would otherwise suppress their own alert (new value already active). */
    private const SELF_SILENCING_SETTINGS = ['notificationsEnabled', 'notifyConfigChanges', 'notificationMinSeverity', 'notificationRecipients'];

    private const FORCED_EVENTS = ['config_lock.disabled', 'config_lock.temporary_unlock', 'config_lock.state_invalid', 'config_lock.state_unavailable',
        'config_lock.modification_attempted', 'plugin.lifecycle_blocked', 'configuration.integrity_failed',
        'license.deactivated', 'license.replaced', 'license.status_changed', 'scripts.approval_changed'];

    public const LICENSE_INDEPENDENT_EVENTS = ['license.deactivated', 'license.replaced', 'license.status_changed', 'plugin.lifecycle_blocked'];

    /** Events that concern one account: its owner is notified too (feature 4). */
    private const OWNER_EVENTS = [
        'admin_login.new_ip', 'admin.user_password_changed', 'admin.user_email_changed', 'admin.user_promoted', 'admin.user_demoted',
        'admin.user_deactivated', 'admin.role_assigned', 'admin.role_removed', 'admin.access_key_created',
        'two_factor.admin_reset', 'two_factor.cli_reset', 'two_factor.disabled', 'two_factor.recovery_used', 'two_factor.verification_failed',
        'password.weak_detected', 'session.ended',
    ];

    private const SHOP_TITLES = [
        'shop.setting_changed' => 'Mail or Shop Email Setting Changed',
        'shop.payment_method_changed' => 'Payment Method Changed',
        'shop.shipping_method_changed' => 'Shipping Method Changed',
        'shop.domain_changed' => 'Sales Channel Domain Changed',
        'shop.sales_channel_changed' => 'Sales Channel Changed',
    ];

    public function onRecorded(SecurityEventRecorded $recorded): void
    {
        if ($this->entitlements !== null && !$this->entitlements->allows(Feature::EMAIL_ALERTS)
            && !\in_array($recorded->event, self::LICENSE_INDEPENDENT_EVENTS, true)) {
            return;
        }
        $alert = $this->map($recorded);
        if ($alert === null) {
            return;
        }
        $owners = $this->ownerEmails($recorded);
        if ($owners !== []) {
            $alert = new Alert($alert->type, $alert->severity, $alert->title, $alert->eventLabel, $alert->facts, $alert->recommendation,
                $alert->dedupScope, $alert->auditId, $owners);
        }
        $setting = str_replace('Solu1Guard25.config.', '', $recorded->context['setting'] ?? '');
        $force = ($recorded->event === 'configuration.changed' && in_array($setting, self::SELF_SILENCING_SETTINGS, true))
            // Weakening a protection, lock/lifecycle attacks and integrity failures cannot be silenced by the same change.
            || ($recorded->event === 'configuration.changed' && in_array($recorded->context['severity'] ?? '', ['high', 'critical'], true))
            || in_array($recorded->event, self::FORCED_EVENTS, true);
        $this->notifications->notify($alert, $force);
    }

    public function map(SecurityEventRecorded $r): ?Alert
    {
        $c = $r->context;
        $event = $r->event;
        $once = 'audit:' . ($r->auditId ?? bin2hex(random_bytes(8)));
        $when = gmdate('Y-m-d H:i') . ' UTC';
        $actorFacts = ['Performed By' => $c['actor'] ?? 'Unknown', 'Source' => $c['source'] ?? 'Unknown', 'Timestamp' => $when];

        if (str_starts_with($event, 'extension.')) {
            $action = substr($event, 10);
            $type = self::EXTENSION_TYPES[$action] ?? null;
            if ($type === null) {
                return null;
            }
            $kind = ($c['extension_type'] ?? 'plugin') === 'app' ? 'App' : 'Plugin';
            $name = $c['extension'] ?? 'Unknown';
            $inferred = ($c['observation'] ?? '') === 'inferred';
            $label = $kind . ' ' . ucfirst($action);
            $facts = [$kind => $name, 'Version' => ($c['version'] ?? '—') . (isset($c['previous_version']) ? ' (previously ' . $c['previous_version'] . ')' : ''),
                'Action' => ucfirst($action) . ($inferred ? ' (detected by inventory reconciliation, exact time and actor unknown)' : '')] + $actorFacts;
            $recommendation = match ($action) {
                'installed' => 'A new ' . strtolower($kind) . ' was installed in your Shopware environment. Please confirm that the installation was authorized and that the extension comes from a trusted source.',
                'updated' => 'Confirm that this update was planned and that the new version comes from a trusted source.',
                'uninstalled' => 'Confirm that this removal was intended. If the removed extension provided security functions, verify that its protection is no longer needed.',
                default => 'Confirm that this change was authorized. Unexpected activation or deactivation of extensions can change the behaviour and security of your shop.',
            };
            $title = ($action === 'installed' ? 'New ' . $kind . ' Installed' : $label) . ' — ' . $name;

            return new Alert($type, $action === 'updated' ? 'low' : 'medium', $title, $label, $facts, $recommendation, $once, $r->auditId);
        }

        if (isset(self::ADMIN_TITLES[$event])) {
            $facts = ['Account' => $c['target'] ?? ($c['user_id'] ?? '—')];
            if (isset($c['role'])) {
                $facts['Role'] = $c['role'];
            }
            if (isset($c['changes'])) {
                $facts['Changes'] = $c['changes'];
            }
            if (isset($c['old_value']) || isset($c['new_value'])) {
                $facts['Previous Value'] = $c['old_value'] ?? '—';
                $facts['New Value'] = $c['new_value'] ?? '—';
            }
            $facts += $actorFacts;
            $severity = $c['severity'] ?? (str_starts_with($event, 'two_factor.') ? 'high' : 'medium');

            return new Alert('admin_change', $severity, self::ADMIN_TITLES[$event], self::ADMIN_TITLES[$event], $facts,
                'Verify that this change was authorized. Unexpected changes to administrator accounts, roles or two-factor authentication can indicate a compromised account.', $once, $r->auditId);
        }

        if ($event === 'configuration.changed') {
            $setting = str_replace('Solu1Guard25.config.', '', $c['setting'] ?? '');
            $facts = ['Setting' => $setting];
            if (isset($c['old_value']) || isset($c['new_value'])) {
                $facts['Previous Value'] = $c['old_value'] ?? '—';
                $facts['New Value'] = $c['new_value'] ?? '—';
            }
            if (isset($c['changes'])) {
                $facts['Changes'] = $c['changes'];
            }
            $severity = $c['severity'] ?? 'low';

            return new Alert('config_change', $severity, 'Security Setting Changed — ' . $setting, 'Security Configuration Changed', $facts + $actorFacts,
                $severity === 'high' ? 'A security protection was weakened. Confirm that this change was authorized and intended.' : 'Confirm that this configuration change was authorized.', $once, $r->auditId);
        }

        if (str_starts_with($event, 'config_lock.') || in_array($event, ['configuration.integrity_failed', 'configuration.imported', 'configuration.reset'], true)) {
            $titles = [
                'config_lock.enabled' => ['Security Configuration Locked', 'low', 'No action needed. Configuration changes now require server-side commands.'],
                'config_lock.disabled' => ['Security Configuration Unlocked', 'high', 'Authorized administrators can now modify security policies. A compromised administrator account could weaken protections. Lock the configuration again after maintenance: bin/console solution25:guard25:config:lock'],
                'config_lock.temporary_unlock' => ['Security Configuration Temporarily Unlocked', 'high', 'During this period authorized administrators may modify security settings. The configuration locks automatically at expiry; lock earlier with bin/console solution25:guard25:config:lock'],
                'config_lock.expired' => ['Temporary Configuration Unlock Expired', 'low', 'The configuration is locked again. No action needed.'],
                'config_lock.state_invalid' => ['Configuration Lock State Tampered', 'critical', 'The stored lock state failed its integrity check, so the configuration is treated as locked. It was changed outside the plugin CLI (directly in the database). Investigate database access, then run bin/console solution25:guard25:config:lock.'],
                'config_lock.state_unavailable' => ['Configuration Lock State Unavailable', 'critical', 'The lock state could not be read; configuration writes are refused. Run the plugin migrations and bin/console solution25:guard25:config:lock-status.'],
                'config_lock.modification_attempted' => ['Attempt to Change the Configuration Lock', 'high', 'Someone tried to change the configuration lock through the Administration or Admin API. The lock is server-managed and was not changed. Review the acting account.'],
                'configuration.integrity_failed' => ['Security Configuration Changed Outside Supported Workflows', 'critical', 'Stored security settings were modified directly in the database. Compare the values with your expected configuration (bin/console solution25:guard25:config:validate) and investigate database access.'],
                'configuration.imported' => ['Security Configuration Imported', 'medium', 'Confirm that this import was planned.'],
                'configuration.reset' => ['Security Setting Reset to Default', 'medium', 'Confirm that this reset was planned.'],
            ];
            [$title, $severity, $recommendation] = $titles[$event] ?? ['Configuration Lock Event', 'medium', 'Review the Security Center.'];
            $facts = array_filter(['Setting' => $c['setting'] ?? null, 'Previous State' => $c['old_value'] ?? null, 'New State' => $c['new_value'] ?? null,
                'Duration' => $event === 'config_lock.temporary_unlock' ? ($c['result'] ?? null) : null, 'Details' => $event !== 'config_lock.temporary_unlock' ? ($c['result'] ?? null) : null,
                'Changes' => $c['changes'] ?? null, 'IP Address' => $c['client_ip'] ?? null]);

            return new Alert('config_change', $c['severity'] ?? $severity, $title, $title, $facts + $actorFacts, $recommendation,
                in_array($event, ['config_lock.state_invalid', 'config_lock.state_unavailable', 'configuration.integrity_failed', 'config_lock.modification_attempted'], true)
                    ? $event . ':' . $this->notifications->cooldownBucket() : $once, $r->auditId);
        }

        if ($event === 'admin_login.ip_lock_removed') {
            return new Alert('authentication', 'low', 'Login Lock Removed for an IP Address', 'IP Login Lock Removed',
                ['IP Address' => $c['client_ip'] ?? '—', 'Removed Via' => $c['result'] ?? '—'] + $actorFacts,
                'Confirm that the lock was removed intentionally.', $once, $r->auditId);
        }

        if ($event === 'configuration.write_rejected') {
            // Aggregated: one alert per cooldown window.
            return new Alert('config_change', 'medium', 'Security Configuration Change Rejected', 'Protected Configuration Change Rejected',
                ['Settings' => $c['setting'] ?? '—', 'Reason' => $c['result'] ?? '—', 'IP Address' => $c['client_ip'] ?? '—',
                    'Note' => 'Further rejections in the current cooldown window are not mailed; see Security events.'] + $actorFacts,
                'Someone tried to change locked security settings. If this was not a planned change, review the acting account.',
                'cfgreject:' . $this->notifications->cooldownBucket(), $r->auditId);
        }

        if ($event === 'plugin.lifecycle_blocked') {
            return new Alert('plugin_lifecycle', 'high', 'Attempt to Disable the Security Plugin Blocked', 'Security Plugin Lifecycle Operation Blocked',
                ['Plugin' => $c['extension'] ?? 'Solu1Guard25', 'Operation' => $c['result'] ?? '—', 'IP Address' => $c['client_ip'] ?? '—'] + $actorFacts,
                'Someone tried to deactivate, uninstall, remove, update or modify the security plugin through the Administration or Admin API. The operation was refused. Review the acting account immediately.',
                'lifecycle:' . ($c['actor_id'] ?? '') . ':' . $this->notifications->cooldownBucket(), $r->auditId);
        }

        if ($event === 'update.security_advisory') {
            return new Alert('advisory', $c['severity'] ?? 'high', 'Security Advisories for Installed Packages', 'Known Vulnerabilities in Installed Packages',
                ['New Advisories' => $c['count'] ?? '?', 'Details' => $c['changes'] ?? '—', 'Timestamp' => $when],
                'Installed Shopware or Composer packages have published security advisories. Plan an update of the affected packages; see Security Center > Security scan (vulnerabilities) for the full list.',
                $once, $r->auditId);
        }

        if ($event === 'password.weak_detected') {
            return new Alert('weak_password', $c['severity'] ?? 'high', 'Weak Administration Password Detected', 'Easily Guessed Password',
                ['Account' => $c['target'] ?? ($this->username($c['user_id'] ?? null)), 'Role' => $c['role'] ?? '—', 'Pattern' => $c['result'] ?? '—', 'Audit depth' => $c['method'] ?? '—', 'Timestamp' => $when],
                'The password of this account can be guessed with a short list of common words (for example the shop or brand name with a number or symbol). Change it now in the Administration (profile > password, or Settings > Users for another account). The password itself is never stored or sent by the plugin.',
                'weakpw:' . ($c['user_id'] ?? '') . ':' . gmdate('Y-m-d'), $r->auditId);
        }

        if ($event === 'password.leaked_login') {
            $owner = $this->connection->fetchOne('SELECT email FROM user WHERE id = :id', ['id' => \Shopware\Core\Framework\Uuid\Uuid::fromHexToBytes((string) ($c['user_id'] ?? '00000000000000000000000000000000'))]);

            return new Alert('weak_password', 'high', 'Administration Login with a Leaked Password', 'Leaked Password Used for Login',
                ['Account' => $c['target'] ?? '—', 'Seen in Data Breaches' => ($c['count'] ?? '—') . ' times (Have I Been Pwned)', 'IP Address' => $c['client_ip'] ?? '—', 'Timestamp' => $when],
                'The account was restricted right after the login: it must choose a new password (after the second factor) before it can work again. Attackers try leaked passwords first; if the login was not made by the account owner, also review recent activity of the account.',
                $once, $r->auditId, \is_string($owner) && $owner !== '' ? [$owner] : []);
        }

        if ($event === 'license.status_changed' && !\in_array($c['new_value'] ?? '', ['active', 'grace'], true)) {
            return new Alert('scan', 'high', 'guard25 Is Switched Off', 'License No Longer Active',
                ['License' => $c['target'] ?? '—', 'Previous Status' => $c['old_value'] ?? '—', 'New Status' => $c['new_value'] ?? '—', 'Timestamp' => $when],
                'guard25 protects this shop only with an active license: two-factor login, IP blocking, scans and alerts are off until it is active again. Renew the subscription on my.solution25 or install a valid key in Security Center > License.',
                'license:' . ($c['new_value'] ?? '') . ':' . $this->notifications->cooldownBucket(), $r->auditId);
        }

        if ($event === 'license.status_changed' && ($c['new_value'] ?? '') === 'grace') {
            return new Alert('scan', 'medium', 'guard25 License Key Renewed', 'New License Key Needed',
                ['License' => $c['target'] ?? '—', 'Previous Status' => $c['old_value'] ?? '—', 'New Status' => 'grace', 'Timestamp' => $when],
                'The license key installed on this shop was replaced by a new key and only works for a short grace period. Install the new key from my.solution25 in Security Center > License before it ends, otherwise every protection switches off.',
                'license:grace:' . $this->notifications->cooldownBucket(), $r->auditId);
        }

        if ($event === 'license.deactivated') {
            return new Alert('scan', 'high', 'guard25 Disconnected', 'License Disconnected',
                ['License' => $c['target'] ?? '—', 'Plan' => $c['old_value'] ?? '—'] + $actorFacts,
                'guard25 no longer protects this shop: two-factor login, IP blocking, scans and alerts are off. If nobody on your team disconnected it, review administrator access at once and install the license again in Security Center > License.',
                $once, $r->auditId);
        }

        if ($event === 'license.replaced') {
            return new Alert('scan', 'high', 'guard25 License Replaced', 'License Replaced',
                ['Previous License' => $c['old_value'] ?? '—', 'New License' => $c['target'] ?? '—', 'New Plan' => $c['new_value'] ?? '—'] + $actorFacts,
                'The plan of the new license decides which protections run on this shop. If nobody on your team replaced the license, review administrator access and install your own license again in Security Center > License.',
                $once, $r->auditId);
        }

        if ($event === 'scripts.approval_changed') {
            return new Alert('config_change', ($c['severity'] ?? 'high') === 'high' ? 'high' : 'medium', 'Storefront Script Approval Changed', 'Storefront Script Approval Changed',
                ['Decision' => $c['result'] ?? '—', 'Items' => str_replace(' | ', "\n", (string) ($c['changes'] ?? '—')), 'Reason' => $c['new_value'] ?? '—'] + $actorFacts,
                'Approved scripts and script hosts no longer raise alerts when they appear on checkout and other storefront pages. Confirm that this approval was made by your team and that every approved script is expected (PCI DSS 4.0 requirement 6.4.3). If not, remove the approval in Security Center > Scripts and review administrator access.',
                $once, $r->auditId);
        }

        if ($event === 'content.script_injected') {
            $facts = ['Content' => $c['target'] ?? '—', 'Added Code' => str_replace(' | ', "\n", (string) ($c['changes'] ?? '—'))];
            if (isset($c['new_value'])) {
                $facts['External Hosts'] = $c['new_value'];
            }

            return new Alert('shop_change', $c['severity'] ?? 'high', 'Executable Code Added to Storefront Content', 'Possible Script Injection', $facts + $actorFacts,
                'Executable code was added to content that is delivered to customers or sent by mail. This is how payment skimmers are injected. Verify the change now; if it is not expected, remove it, change the password of the acting account and review recent administrator activity.',
                $once, $r->auditId);
        }

        if (isset(self::SHOP_TITLES[$event])) {
            $facts = array_filter(['Setting' => $c['setting'] ?? null, 'Object' => $c['target'] ?? null, 'Changes' => $c['changes'] ?? null,
                'Previous Value' => $c['old_value'] ?? null, 'New Value' => $c['new_value'] ?? null]);

            return new Alert('shop_change', $c['severity'] ?? 'high', self::SHOP_TITLES[$event], self::SHOP_TITLES[$event], $facts + $actorFacts,
                'Changes to payment handlers, domains, sales channels or the mail transport can redirect customer payments, orders or password-reset mails. Confirm that this change was authorized.',
                $once, $r->auditId);
        }

        if ($event === 'session.ended' && ($c['method'] ?? '') !== 'automatic') {
            return new Alert('admin_change', $c['severity'] ?? 'medium', 'Administration Sessions Ended', 'Administration Sessions Ended',
                ['Account' => $this->username($c['user_id'] ?? null), 'Sessions Ended' => $c['count'] ?? '—', 'Reason' => $c['result'] ?? '—', 'IP Address' => $c['client_ip'] ?? '—'] + $actorFacts,
                'Administration sessions of this account were signed out. If you did not do this yourself, change your password, check your two-factor authentication and contact an administrator.',
                $once, $r->auditId);
        }

        if ($event === 'scan.new_findings') {
            return new Alert('scan', ($c['severity'] ?? 'high') === 'critical' ? 'critical' : 'high', 'Security Scan Found New Problems', 'New Critical or High Scan Findings',
                ['New Findings' => $c['count'] ?? '—', 'Open Findings Now' => $c['result'] ?? '—', 'Findings' => str_replace(' | ', "\n", (string) ($c['changes'] ?? '—')), 'Timestamp' => $when],
                'Review the findings in Security Center > Security scan. Fix the problem, or ignore findings you have checked; file changes are accepted after review (for example right after a deployment).',
                $once, $r->auditId);
        }

        // Authentication signals (repeatable): deduplicated per subject and cooldown window.
        $bucket = $this->notifications->cooldownBucket();
        switch ($event) {
            case 'admin_login.ip_locked':
            case 'admin_login.ip_lock_extended':
                // One alert per cooldown window, however many addresses are locked (no mail flood).
                return new Alert('authentication', 'medium', 'Administration Login Locks Activated', 'IP Address Locked After Failed Logins',
                    ['First Locked IP Address' => $c['client_ip'] ?? '—', 'Timestamp' => $when,
                        'Note' => 'Further locks in the current cooldown window are not mailed; see Security events or Authentication > Locked IP addresses.'],
                    'Repeated failed Administration logins came from this address. If you do not recognise it, no action is needed beyond monitoring; if it is your own network, check for a compromised password manager or script.',
                    'lock:' . $bucket, $r->auditId);
            case 'storefront_login.ip_locked':
                // One alert per cooldown window, however many addresses are banned (credential-stuffing waves).
                return new Alert('storefront_login', 'medium', 'Storefront Login Bans Activated', 'IP Address Banned After Failed Customer Logins',
                    ['First Banned IP Address' => $c['client_ip'] ?? '—', 'Ban Number' => $c['count'] ?? '—', 'Banned' => $c['result'] ?? '—', 'Timestamp' => $when,
                        'Note' => 'Further bans in the current cooldown window are not mailed; see Security Center > Storefront protection.'],
                    'Repeated failed customer logins came from this address, typically password guessing or credential stuffing with leaked customer lists. No action is needed while the bans hold; if many addresses are banned, consider asking affected customers to change their passwords.',
                    'sflock:' . $bucket, $r->auditId);
            case 'two_factor.recovery_used':
                return new Alert('authentication', isset($c['count']) && (int) $c['count'] <= 2 ? 'high' : 'medium', 'Recovery Code Used', 'Two-Factor Recovery Code Used',
                    ['Account' => $this->username($c['user_id'] ?? null), 'Recovery Codes Left' => $c['count'] ?? '—', 'IP Address' => $c['client_ip'] ?? '—', 'Timestamp' => $when],
                    'A one-time recovery code was used instead of the authenticator app. Confirm with the account owner; if unexpected, reset their two-factor authentication and password.', $once, $r->auditId);
            case 'admin_login.new_ip':
                return new Alert('authentication', 'low', 'Administration Login from a New IP Address', 'Login from a Previously Unseen IP Address',
                    ['Account' => $c['target'] ?? '—', 'IP Address' => $c['client_ip'] ?? '—', 'Timestamp' => $when],
                    'A new IP address is only a signal, not proof of compromise. Confirm with the account owner if the login is unexpected.',
                    'newip:' . ($c['user_id'] ?? '') . ':' . ($c['client_ip'] ?? '') . ':' . $bucket, $r->auditId);
            case 'admin_login.network_blocked':
                return new Alert('authentication', ($c['severity'] ?? 'medium') === 'high' ? 'high' : 'medium', 'Administration Access from Outside the Allowlist Blocked', 'Blocked Administration Access',
                    ['First Blocked IP Address' => $c['client_ip'] ?? '—', 'Access Type' => $c['method'] ?? '—', 'Timestamp' => $when,
                        'Note' => 'Further blocks in the current cooldown window are not mailed; see Security events.'],
                    'Someone used Administration credentials or a user token from a network that is not in the Administration network allowlist. If it was a colleague, add their network to the allowlist; otherwise change the password of the affected account.',
                    'netblock:' . $bucket, $r->auditId);
            case 'two_factor.verification_failed':
                $threshold = max(2, min(100, $this->config->getInt('Solu1Guard25.config.authFailedTotpThreshold') ?: 5));
                $userId = $c['user_id'] ?? null;
                if ($userId === null) {
                    return null;
                }
                $failures = (int) $this->connection->fetchOne(
                    "SELECT COUNT(*) FROM s25_guard25_audit WHERE event = 'two_factor.verification_failed' AND occurred_at > UTC_TIMESTAMP(3) - INTERVAL 15 MINUTE
                     AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.user_id')) = :id",
                    ['id' => $userId]
                );
                if ($failures < $threshold) {
                    return null;
                }

                return new Alert('authentication', 'high', 'Repeated Failed Two-Factor Attempts', 'Repeated Failed Two-Factor Verification',
                    ['Account' => $this->username($userId), 'Failed Attempts (15 min)' => (string) $failures, 'IP Address' => $c['client_ip'] ?? '—', 'Timestamp' => $when],
                    'Someone with this account\'s password is failing the second factor. The password is likely known to a third party: change it and review the account.',
                    'totpfail:' . $userId . ':' . $bucket, $r->auditId);
        }

        return null;
    }

    /** @return list<string> */
    private function ownerEmails(SecurityEventRecorded $r): array
    {
        $userId = $r->context['user_id'] ?? null;
        if (!in_array($r->event, self::OWNER_EVENTS, true) || $userId === null || !ctype_xdigit($userId) || strlen($userId) !== 32) {
            return [];
        }
        $current = $this->connection->fetchOne('SELECT email FROM user WHERE id = :id AND active = 1', ['id' => hex2bin($userId)]);
        if (!is_string($current)) {
            return []; // inactive or deleted account: nobody is mailed on its behalf
        }
        $emails = [$current];
        // Email changes: the previous address is told as well (transient value, never persisted).
        foreach ((array) ($r->transient['owner_emails'] ?? []) as $email) {
            if (is_string($email)) {
                $emails[] = $email;
            }
        }

        return array_values(array_unique(array_map('strtolower', $emails)));
    }

    private function username(?string $userId): string
    {
        if ($userId === null || !ctype_xdigit($userId) || strlen($userId) !== 32) {
            return '—';
        }
        $name = $this->connection->fetchOne('SELECT username FROM user WHERE id = :id', ['id' => hex2bin($userId)]);

        return is_string($name) ? $name : $userId;
    }
}
