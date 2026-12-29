<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

/**
 * @phpstan-import-type FileFinding from CloudScanClient
 * @phpstan-import-type SiteFinding from CloudScanClient
 */
final class ScanFindingTexts
{
    public const CONTENT_AREAS = [
        'product' => 'a product description or layout',
        'category' => 'a category description or layout',
        'cms_page' => 'a Shopping Experiences (CMS) page',
        'snippet' => 'a text snippet',
        'mail_template' => 'an email template',
        'setting' => 'a setting',
    ];

    private const TYPES = [
        'malware.signature' => 'malware_signature',
        'malware.forbidden_location' => 'php_in_forbidden_location',
        'malware.double_extension' => 'double_extension',
        'package.modified' => 'package_modified',
        'package.unknown_php' => 'package_unknown_php',
        'server.php_end_of_life' => 'php_end_of_life',
        'server.php_end_of_life_soon' => 'php_end_of_life_soon',
        'server.env_world_readable' => 'env_world_readable',
        'server.proxy_not_trusted' => 'proxy_not_trusted',
        'server.disk_space_low' => 'disk_space_low',
        'server.scheduled_tasks_not_running' => 'scheduled_tasks_not_running',
        'server.queue_backlog' => 'queue_backlog',
        'server.app_env_not_prod' => 'app_env_not_prod',
        'server.debug_enabled' => 'debug_enabled',
        'server.https_missing' => 'https_missing',
        'server.trusted_hosts_missing' => 'trusted_hosts_missing',
        'server.app_secret_weak' => 'app_secret_weak',
        'server.rate_limiter_disabled' => 'rate_limiter_disabled',
        'server.admin_worker_enabled' => 'admin_worker_enabled',
        'server.html_sanitizer_disabled' => 'html_sanitizer_disabled',
        'headers.hsts_missing' => 'hsts_missing',
        'headers.frame_protection_missing' => 'frame_protection_missing',
        'headers.nosniff_missing' => 'nosniff_missing',
        'headers.referrer_policy_missing' => 'referrer_policy_missing',
        'headers.csp_missing' => 'csp_missing',
        'public_files.risky_file' => 'risky_file_in_public',
        'public_files.ds_store' => 'risky_file_in_public',
        'content.obfuscated_script' => 'content_obfuscated_script',
        'content.redirect' => 'content_redirect',
        'content.hidden_iframe' => 'content_hidden_iframe',
        'content.foreign_script' => 'content_foreign_script',
        'content.inline_script' => 'content_inline_script',
    ];

    private const TITLES = [
        'malware.forbidden_location' => 'PHP file in a folder where code never belongs (web root or uploads)',
        'malware.double_extension' => 'File disguised with a double extension (like image.php.jpg)',
        'package.modified' => 'File differs from the official release of %package%',
        'package.unknown_php' => 'PHP file that the official release of %package% does not contain',
        'server.env_world_readable' => 'The .env file (database password, app secret) is readable by every user on the server',
        'server.proxy_not_trusted' => 'All visitor IPs look private: the shop seems to be behind a proxy that is not configured in TRUSTED_PROXIES',
        'server.scheduled_tasks_not_running' => 'Scheduled tasks are not running: security alerts, retention, audits and automatic scans are not happening',
        'server.queue_backlog' => 'Background jobs are waiting for more than an hour: security alert emails may be delayed',
        'server.app_env_not_prod' => 'The shop does not run in production mode (APP_ENV is not "prod"): errors and internals can be shown to visitors',
        'server.debug_enabled' => 'Debug mode is on (APP_DEBUG): visitors can see stack traces, paths and configuration',
        'server.https_missing' => 'The shop address (APP_URL) does not use HTTPS: logins and customer data travel unencrypted',
        'server.trusted_hosts_missing' => 'No trusted hosts are configured (TRUSTED_HOSTS): forged Host headers can poison links in emails and caches',
        'server.app_secret_weak' => 'The application secret (APP_SECRET) is short, simple or a known example value: signed tokens and encrypted data can be forged',
        'server.rate_limiter_disabled' => 'Shopware rate limiting is switched off for: %limiters%',
        'server.admin_worker_enabled' => 'The Administration worker runs background jobs in the browser of logged-in users: switch it off and use a real message queue worker',
        'server.html_sanitizer_disabled' => 'Shopware\'s HTML sanitizer is switched off: administrators can store scripts in content fields',
        'headers.hsts_missing' => 'The storefront does not tell browsers to always use HTTPS (Strict-Transport-Security missing or shorter than 180 days)',
        'headers.frame_protection_missing' => 'The storefront can be embedded in frames on other websites (no X-Frame-Options or CSP frame-ancestors): clickjacking is possible',
        'headers.nosniff_missing' => 'The storefront does not send X-Content-Type-Options: nosniff',
        'headers.referrer_policy_missing' => 'The storefront sends no Referrer-Policy: full page addresses can leak to other websites',
        'headers.csp_missing' => 'The storefront sends no Content-Security-Policy: injected scripts are not restricted by the browser',
        'public_files.risky_file' => 'Backup, archive or log file in the web root (anyone can download it)',
        'public_files.ds_store' => 'macOS folder index in the web root (reveals file names)',
        'content.obfuscated_script' => 'Obfuscated script code in %area%',
        'content.redirect' => 'Redirect to another website in %area%',
        'content.hidden_iframe' => 'Hidden frame in %area%',
        'content.foreign_script' => 'Script from an unknown external website in %area%',
        'content.inline_script' => 'Script code in %area% (check that it is expected)',
    ];

    public static function type(string $id): string
    {
        return self::TYPES[$id] ?? mb_substr(str_replace('.', '_', $id), 0, 64);
    }

    /** @param FileFinding $finding */
    public static function fileTitle(array $finding): string
    {
        if ($finding['id'] === 'malware.signature') {
            return $finding['name'] ?? 'Known malware pattern';
        }

        return self::fill($finding['id'], ['package' => $finding['package'] ?? 'a package'], $finding['name']);
    }

    /** @param SiteFinding $finding */
    public static function siteTitle(array $finding, ?string $area = null): string
    {
        $params = $finding['params'];
        $version = $params['version'] ?? '';

        return match ($finding['id']) {
            'server.php_end_of_life' => isset($params['until'])
                ? \sprintf('PHP %s no longer receives security fixes (since %s)', $version, $params['until'])
                : \sprintf('PHP %s no longer receives security fixes', $version),
            'server.php_end_of_life_soon' => \sprintf('PHP %s stops receiving security fixes on %s', $version, $params['until'] ?? 'soon'),
            'server.disk_space_low' => $finding['severity'] === 'high'
                ? \sprintf('Only %s GB disk space left', $params['freeGb'] ?? '?')
                : \sprintf('Less than 5%% disk space left (%s GB)', $params['freeGb'] ?? '?'),
            'server.rate_limiter_disabled' => self::fill($finding['id'], ['limiters' => $params['limiters'] ?? $finding['item'] ?? 'one or more limiters'], null),
            default => self::fill($finding['id'], ['area' => self::CONTENT_AREAS[$area ?? ''] ?? 'stored content'], null),
        };
    }

    /** @param array<string, string> $values */
    private static function fill(string $id, array $values, ?string $name): string
    {
        $template = self::TITLES[$id] ?? null;
        if ($template === null) {
            return $name ?? \sprintf('Security finding from the guard25 service (%s)', $id);
        }
        foreach ($values as $key => $value) {
            $template = str_replace('%' . $key . '%', $value, $template);
        }

        return $template;
    }
}
