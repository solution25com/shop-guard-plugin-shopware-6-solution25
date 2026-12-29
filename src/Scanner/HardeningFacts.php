<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Shopware\Core\DevOps\Environment\EnvironmentHelper;
use Solu1Guard25\Cloud\MonitorUrl;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class HardeningFacts
{
    public const HEADERS = ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy'];
    private const PLACEHOLDER_SECRETS = [
        'secret_placeholder', 'thistokenisnotsosecretchangeit', '!changeme!', 'changeme', 'change_me', 'changethis', 'secret', 'appsecret', 'app_secret',
        'shopware', 'password', 's$cretf0rt3st', 'def00000bb5acb32b54ff8ee130270586eec0e878f7337dc7a837acc31d3ff00f93a56b595448b4b29664847dd51991b3314ff65aeeeb761a133b0ec0e070433bff08e48',
    ];
    private const MAX_HEADER = 2000;

    /**
     * @param array<string, mixed>|null $rateLimiters
     */
    public function __construct(
        private readonly HttpClientInterface $httpClient,
        private readonly SelfCheckToken $selfCheckToken,
        private readonly MonitorUrl $monitorUrl,
        private readonly string $environment,
        private readonly bool $debug,
        #[\SensitiveParameter] private readonly string $appSecret,
        private readonly mixed $trustedHosts,
        private readonly ?array $rateLimiters,
        private readonly mixed $adminWorker,
        private readonly mixed $htmlSanitizer,
    ) {
    }

    /** @return array<string, mixed> */
    public function collect(): array
    {
        $appUrl = (string) EnvironmentHelper::getVariable('APP_URL', '');
        $facts = [
            'appEnv' => mb_substr($this->environment, 0, 32),
            'appDebug' => $this->debug,
            'trustedHostsSet' => $this->trustedHostsSet(),
            'appSecretWeak' => self::secretWeak($this->appSecret),
            'rateLimiterDisabled' => $this->disabledLimiters(),
        ];
        if ($appUrl !== '' && \is_string(parse_url($appUrl, \PHP_URL_SCHEME))) {
            $facts['appUrlHttps'] = strtolower((string) parse_url($appUrl, \PHP_URL_SCHEME)) === 'https';
        }
        if (\is_bool($this->adminWorker)) {
            $facts['adminWorker'] = $this->adminWorker;
        }
        if (\is_bool($this->htmlSanitizer)) {
            $facts['htmlSanitizer'] = $this->htmlSanitizer;
        }
        $facts['headers'] = $this->headers();

        return $facts;
    }

    public static function secretWeak(#[\SensitiveParameter] string $secret): bool
    {
        if (\strlen($secret) < 32 || \count(array_unique(str_split($secret))) < 10) {
            return true;
        }

        return \in_array(strtolower($secret), self::PLACEHOLDER_SECRETS, true);
    }

    /** @return array<string, ?string>|null */
    public function headers(): ?array
    {
        $url = $this->monitorUrl->get();
        if ($url === null) {
            return null;
        }
        try {
            $response = $this->httpClient->request('GET', $url, [
                'headers' => [SelfCheckToken::HEADER => $this->selfCheckToken->create((string) parse_url($url, \PHP_URL_PATH)), 'User-Agent' => 'guard25 self-check'],
                'max_redirects' => 3,
                'timeout' => 5,
                'max_duration' => 10,
            ]);
            $status = $response->getStatusCode();
            $received = $response->getHeaders(false);
            $response->cancel();
        } catch (\Throwable) {
            return null;
        }
        if ($status < 200 || $status >= 400) {
            return null;
        }
        $headers = [];
        foreach (self::HEADERS as $name) {
            $values = $received[$name] ?? [];
            $value = $values === [] ? null : trim(implode(', ', array_map('strval', $values)));
            $headers[$name] = $value === null || $value === '' ? null : mb_substr($value, 0, self::MAX_HEADER);
        }

        return $headers;
    }

    private function trustedHostsSet(): bool
    {
        $configured = $this->trustedHosts;
        if (\is_array($configured)) {
            return array_filter($configured, static fn (mixed $host): bool => \is_string($host) && trim($host) !== '') !== [];
        }

        return (\is_string($configured) && trim($configured) !== '') || trim((string) EnvironmentHelper::getVariable('TRUSTED_HOSTS', '')) !== '';
    }

    /** @return list<string> */
    private function disabledLimiters(): array
    {
        $disabled = [];
        foreach ($this->rateLimiters ?? [] as $name => $limiter) {
            if (\is_string($name) && \is_array($limiter) && ($limiter['enabled'] ?? true) === false && preg_match('/^[A-Za-z0-9_.-]{1,64}$/D', $name) === 1) {
                $disabled[] = $name;
            }
        }
        sort($disabled);

        return \array_slice($disabled, 0, 50);
    }
}
