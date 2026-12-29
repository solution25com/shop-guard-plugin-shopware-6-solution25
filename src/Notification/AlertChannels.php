<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Configuration\SensitiveSettingCipher;

final class AlertChannels
{
    public const URL_SETTINGS = ['slack' => 'alertSlackUrl', 'teams' => 'alertTeamsUrl', 'webhook' => 'alertWebhookUrl'];
    public const SECRET_SETTING = 'alertWebhookSecret';
    public const SETTINGS = ['alertSlackUrl', 'alertTeamsUrl', 'alertWebhookUrl', self::SECRET_SETTING];
    private const PREFIX = 'Solu1Guard25.config.';
    private const SLACK_HOST = 'hooks.slack.com';
    private const MAX_URL = 2048;

    public function __construct(
        private readonly SystemConfigService $config,
        private readonly SensitiveSettingCipher $cipher,
    ) {
    }

    /** @return list<array{type: string, url: string, secret?: string}> */
    public function payload(): array
    {
        $channels = [];
        foreach (self::URL_SETTINGS as $type => $name) {
            $url = $this->url($name);
            if ($url === null || !self::validUrl($type, $url)) {
                continue;
            }
            $channel = ['type' => $type, 'url' => $url];
            if ($type === 'webhook') {
                $secret = $this->cipher->reveal($this->config->get(self::PREFIX . self::SECRET_SETTING));
                if ($secret !== null && self::validSecret($secret)) {
                    $channel['secret'] = $secret;
                }
            }
            $channels[] = $channel;
        }

        return $channels;
    }

    /** @return list<array{type: string, host: string, signed: bool}> */
    public function summary(): array
    {
        return array_map(static fn (array $channel): array => [
            'type' => $channel['type'],
            'host' => (string) parse_url($channel['url'], \PHP_URL_HOST),
            'signed' => isset($channel['secret']),
        ], $this->payload());
    }

    public static function validSetting(string $name, mixed $value): bool
    {
        if (!\is_string($value)) {
            return false;
        }
        $value = trim($value);
        if ($name === self::SECRET_SETTING) {
            return $value === '' || self::validSecret($value);
        }
        $type = array_search($name, self::URL_SETTINGS, true);

        return \is_string($type) && ($value === '' || self::validUrl($type, $value));
    }

    public static function validUrl(string $type, string $url): bool
    {
        if (\strlen($url) > self::MAX_URL || preg_match('/[\x00-\x20\x7F]/', $url) === 1) {
            return false;
        }
        $parts = parse_url($url);
        if (!\is_array($parts) || strtolower((string) ($parts['scheme'] ?? '')) !== 'https' || !isset($parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || (isset($parts['port']) && $parts['port'] !== 443)) {
            return false;
        }
        $host = strtolower($parts['host']);
        $ip = trim($host, '[]');
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.localhost')
            || (filter_var($host, \FILTER_VALIDATE_DOMAIN, \FILTER_FLAG_HOSTNAME) === false && filter_var($ip, \FILTER_VALIDATE_IP) === false)) {
            return false;
        }
        if (filter_var($ip, \FILTER_VALIDATE_IP) !== false && filter_var($ip, \FILTER_VALIDATE_IP, \FILTER_FLAG_NO_PRIV_RANGE | \FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        return $type !== 'slack' || $host === self::SLACK_HOST;
    }

    public static function validSecret(string $secret): bool
    {
        return preg_match('/^[\x21-\x7E]{16,128}$/D', $secret) === 1;
    }

    private function url(string $name): ?string
    {
        return $this->cipher->reveal($this->config->get(self::PREFIX . $name));
    }
}
