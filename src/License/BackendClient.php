<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Symfony\Contracts\HttpClient\HttpClientInterface;

final class BackendClient
{
    public function __construct(
        private readonly HttpClientInterface $httpClient,
        private readonly LicenseSettings $settings,
    ) {
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, body: array<string, mixed>}
     */
    public function post(string $path, array $body, #[\SensitiveParameter] ?string $token = null, int $timeout = 10, int $maxDuration = 30): array
    {
        $headers = ['Accept' => 'application/json', 'User-Agent' => 'guard25-Shopware-Plugin'];
        if ($token !== null) {
            $headers['Authorization'] = 'Bearer ' . $token;
        }

        return $this->send('POST', $path, [
            'json' => $body === [] ? new \stdClass() : $body,
            'headers' => $headers,
            'timeout' => $timeout,
            'max_duration' => $maxDuration,
        ]);
    }

    /** @return array{status: int, body: array<string, mixed>} */
    public function get(string $path, int $timeout = 5, int $maxDuration = 10): array
    {
        return $this->send('GET', $path, [
            'headers' => ['Accept' => 'application/json', 'User-Agent' => 'guard25-Shopware-Plugin'],
            'timeout' => $timeout,
            'max_duration' => $maxDuration,
        ]);
    }

    /**
     * @param array<string, mixed> $options
     * @return array{status: int, body: array<string, mixed>}
     */
    private function send(string $method, string $path, array $options): array
    {
        try {
            $response = $this->httpClient->request($method, $this->settings->apiUrl() . $path, $options);
            $status = $response->getStatusCode();
            $content = $status === 204 ? '' : $response->getContent(false);
            $decoded = $content === '' ? [] : json_decode($content, true);

            return ['status' => $status, 'body' => \is_array($decoded) ? $decoded : []];
        } catch (\Throwable) {
            return ['status' => 0, 'body' => []];
        }
    }
}
