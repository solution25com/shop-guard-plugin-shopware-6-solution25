<?php declare(strict_types=1);

namespace Solu1Guard25\License;

final class Feature
{
    public const IP_BLOCKING = 'ip_blocking';
    public const LEAKED_PASSWORDS = 'leaked_passwords';
    public const ACTIVITY_LOG = 'activity_log';
    public const MALWARE_SCAN = 'malware_scan';
    public const TWO_FACTOR = 'two_factor';
    public const SECURITY_SCAN = 'security_scan';
    public const FIREWALL = 'firewall';
    public const EMAIL_ALERTS = 'email_alerts';
    public const VULNERABILITY_ALERTS = 'vulnerability_alerts';
    public const SECURITY_REPORTS = 'security_reports';
    public const CLOUD_CHECK = 'cloud_check';
    public const OFFSITE_LOG = 'offsite_log';
    public const OFFSITE_ALERTS = 'offsite_alerts';
    public const IP_REPUTATION = 'ip_reputation';
    public const UPTIME_MONITORING = 'uptime_monitoring';
    public const DOMAIN_MONITORING = 'domain_monitoring';
    public const BLOCKLIST_MONITORING = 'blocklist_monitoring';
    public const ALERT_CHANNELS = 'alert_channels';
    public const SCRIPT_MONITORING = 'script_monitoring';
    public const VIRTUAL_PATCHING = 'virtual_patching';

    public const ALL = [
        self::IP_BLOCKING, self::LEAKED_PASSWORDS, self::ACTIVITY_LOG, self::MALWARE_SCAN,
        self::TWO_FACTOR, self::SECURITY_SCAN, self::FIREWALL, self::EMAIL_ALERTS, self::VULNERABILITY_ALERTS, self::SECURITY_REPORTS,
        self::CLOUD_CHECK, self::OFFSITE_LOG, self::OFFSITE_ALERTS, self::IP_REPUTATION, self::UPTIME_MONITORING,
        self::DOMAIN_MONITORING, self::BLOCKLIST_MONITORING, self::ALERT_CHANNELS, self::SCRIPT_MONITORING, self::VIRTUAL_PATCHING,
    ];
}
