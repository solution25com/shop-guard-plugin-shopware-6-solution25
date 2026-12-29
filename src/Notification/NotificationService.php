<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Symfony\Component\Asset\PackageInterface;

final class NotificationService
{
    public const CHANNEL_MAIL = 'mail';
    public const CHANNEL_CLOUD = 'cloud';
    public const CLOUD_RECIPIENT = 'guard25 cloud';

    private bool $pending = false;

    /** @var array<string, array{0: string, 1: string}> */
    private const SEVERITY_COLOURS = [
        'critical' => ['#fef3f2', '#b42318'],
        'high' => ['#fffaeb', '#b54708'],
        'medium' => ['#eff8ff', '#175cd3'],
        'low' => ['#f2f4f7', '#344054'],
    ];

    public function __construct(
        private readonly Connection $connection,
        private readonly NotificationSettings $settings,
        private readonly RecipientResolver $recipients,
        private readonly SystemConfigService $config,
        private readonly string $environment,
        private readonly ?PackageInterface $assetPackage = null,
        private readonly string $appUrl = '',
        private readonly ?Entitlements $entitlements = null,
    ) {
    }

    public function cloudDelivery(): bool
    {
        return $this->entitlements !== null && $this->entitlements->allows(Feature::EMAIL_ALERTS);
    }

    public function notify(Alert $alert, bool $force = false): int
    {
        $administrators = $force || ($this->settings->isEnabled($alert->type) && $this->settings->meetsSeverity($alert->severity));
        $cloud = $administrators && $this->cloudDelivery();
        $recipients = $administrators && !$cloud ? $this->recipients->resolve() : [];
        if ($alert->ownerEmails !== [] && $this->settings->ownerNotificationsEnabled()) {
            foreach ($alert->ownerEmails as $email) {
                $email = strtolower(trim((string) $email));
                if (filter_var($email, FILTER_VALIDATE_EMAIL) !== false) {
                    $recipients[] = $email;
                }
            }
        }
        $recipients = array_values(array_unique($recipients));
        if ($recipients === [] && !$cloud) {
            return 0;
        }
        $subject = mb_substr('[guard25] ' . $alert->title, 0, 255);
        $facts = ['Shop' => $this->config->getString('core.basicInformation.shopName') ?: 'Shopware', 'Environment' => $this->environment] + $alert->facts;
        $text = $this->renderText($alert, $facts);
        $html = $this->renderHtml($alert, $facts);
        $queued = 0;
        if ($cloud) {
            $queued += $this->queue($alert, hash('sha256', 'cloud' . "\0" . $alert->type . "\0" . $alert->dedupScope, true), self::CLOUD_RECIPIENT, self::CHANNEL_CLOUD, $subject, $text, $html);
        }
        foreach ($recipients as $recipient) {
            $queued += $this->queue($alert, hash('sha256', $alert->type . "\0" . $alert->dedupScope . "\0" . $recipient, true), $recipient, self::CHANNEL_MAIL, $subject, $text, $html);
        }
        $this->pending = $this->pending || $queued > 0;

        return $queued;
    }

    public function hasPendingFromThisProcess(): bool
    {
        return $this->pending;
    }

    private function queue(Alert $alert, string $dedupKey, string $recipient, string $channel, string $subject, string $text, string $html): int
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.v');

        return (int) $this->connection->executeStatement(
            'INSERT IGNORE INTO s25_guard25_notification
             (dedup_key, audit_id, type, severity, recipient, channel, subject, body_text, body_html, status, attempts, next_attempt_at, created_at)
             VALUES (:dedup, :audit, :type, :severity, :recipient, :channel, :subject, :text, :html, :status, 0, :now, :now)',
            [
                'dedup' => $dedupKey, 'audit' => $alert->auditId, 'type' => $alert->type, 'severity' => $alert->severity, 'recipient' => $recipient,
                'channel' => $channel, 'subject' => $subject, 'text' => $text, 'html' => $html, 'status' => 'pending', 'now' => $now,
            ],
            ['dedup' => ParameterType::BINARY]
        );
    }

    public function cooldownBucket(): string
    {
        return (string) intdiv(time(), $this->settings->cooldownSeconds());
    }

    /** @param array<string, string> $facts */
    private function renderText(Alert $alert, array $facts): string
    {
        $lines = ['GUARD25 ALERT', $alert->title, '', 'Security Event: ' . $alert->eventLabel, ''];
        foreach ($facts as $label => $value) {
            $lines[] = $label . ': ' . $value;
        }
        $lines[] = 'Severity: ' . ucfirst($alert->severity);
        $lines[] = '';
        $lines[] = 'Security recommendation:';
        $lines[] = $alert->recommendation;
        if ($this->securityCenterUrl() !== '') {
            $lines[] = '';
            $lines[] = 'Open the Security Center: ' . $this->securityCenterUrl();
        }
        $lines[] = '';
        $lines[] = '-- guard25. Configure notifications in Settings > guard25 > Notifications.';

        return implode("\n", $lines);
    }

    /** @param array<string, string> $facts */
    private function renderHtml(Alert $alert, array $facts): string
    {
        $e = static fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        [$tint, $ink] = self::SEVERITY_COLOURS[$alert->severity] ?? self::SEVERITY_COLOURS['low'];
        $shop = $facts['Shop'] ?? 'Shopware';
        $environment = $facts['Environment'] ?? '';
        unset($facts['Shop'], $facts['Environment']);

        $rows = '';
        $last = array_key_last($facts);
        foreach ($facts as $label => $value) {
            $border = $label === $last ? '' : 'border-bottom:1px solid #eaecf0;';
            $rows .= '<tr><td width="38%" valign="top" style="padding:11px 14px;color:#667085;background-color:#f9fafb;' . $border . '">' . $e((string) $label) . '</td>'
                . '<td valign="top" style="padding:11px 14px;color:#101828;font-weight:500;word-break:break-word;' . $border . '">' . $e((string) $value) . '</td></tr>';
        }
        $table = $rows === '' ? '' : '<tr><td style="padding:14px 32px 8px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid #eaecf0;border-radius:8px;border-collapse:separate;font-size:14px;line-height:20px;">' . $rows . '</table></td></tr>';

        $logo = $this->logoUrl();
        $brand = ($logo !== '' ? '<td style="padding-right:10px;"><img src="' . $e($logo) . '" width="26" height="32" alt="" style="display:block;border:0;"></td>' : '')
            . '<td style="font-size:13px;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:#98a2b3;">guard25</td>';
        $button = $this->securityCenterUrl() === '' ? '' : '<tr><td style="padding:18px 32px 8px;"><a href="' . $e($this->securityCenterUrl()) . '" style="display:inline-block;padding:11px 20px;background-color:#1570ef;border-radius:6px;color:#ffffff;font-size:14px;font-weight:600;text-decoration:none;">Open Security Center</a></td></tr>';

        return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . $e($alert->title) . '</title></head>'
            . '<body style="margin:0;padding:0;background-color:#f2f4f7;">'
            . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f2f4f7;"><tr><td align="center" style="padding:32px 12px;">'
            . '<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:600px;background-color:#ffffff;border:1px solid #e4e7ec;border-radius:10px;font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,Helvetica,Arial,sans-serif;">'
            . '<tr><td style="background-color:#101828;border-radius:10px 10px 0 0;padding:22px 32px;">'
            . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>' . $brand . '</tr></table></td>'
            . '<td align="right" style="font-size:12px;color:#98a2b3;">' . $e(gmdate('j M Y, H:i') . ' UTC') . '</td></tr></table>'
            . '<div style="margin-top:10px;font-size:21px;line-height:28px;font-weight:600;color:#ffffff;">' . $e($alert->title) . '</div>'
            . '<div style="margin-top:4px;font-size:13px;color:#d0d5dd;">' . $e($shop) . ($environment !== '' ? ' &middot; ' . $e($environment) : '') . '</div>'
            . '</td></tr>'
            . '<tr><td style="padding:24px 32px 4px;font-size:15px;line-height:23px;color:#344054;">'
            . '<span style="display:inline-block;padding:2px 10px;margin-right:8px;border-radius:999px;background-color:' . $tint . ';color:' . $ink . ';font-size:12px;font-weight:600;">' . $e(ucfirst($alert->severity)) . '</span>'
            . $e($alert->eventLabel) . '</td></tr>'
            . $table
            . '<tr><td style="padding:14px 32px 4px;"><div style="padding:12px 14px;background-color:#fffaeb;border-left:4px solid #f79009;border-radius:6px;font-size:14px;line-height:21px;color:#344054;"><strong style="color:#101828;">Security recommendation</strong><br>' . $e($alert->recommendation) . '</div></td></tr>'
            . $button
            . '<tr><td style="padding:22px 32px 26px;font-size:12px;line-height:18px;color:#98a2b3;">If you did not expect this, check it in the Administration right away.<br>Sent by guard25. Configure notifications in Settings &gt; guard25 &gt; Notifications.</td></tr>'
            . '</table></td></tr></table></body></html>';
    }

    private function securityCenterUrl(): string
    {
        $base = rtrim($this->appUrl, '/');

        return str_starts_with($base, 'https://') || str_starts_with($base, 'http://') ? $base . '/admin#/s25/guard25/scan' : '';
    }

    private function logoUrl(): string
    {
        if ($this->assetPackage === null) {
            return '';
        }
        try {
            $url = $this->assetPackage->getUrl('bundles/solu1guard25/email/security-mark.png');
        } catch (\Throwable) {
            return '';
        }

        return str_starts_with($url, 'https://') || str_starts_with($url, 'http://') ? $url : '';
    }
}
