<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Solu1Guard25\License\BackendClient;
use Solu1Guard25\License\LicenseService;

final class CloudClient
{
    public const OK = 'ok';
    public const UNLICENSED = 'unlicensed';
    public const NOT_IN_PLAN = 'not_in_plan';
    public const RATE_LIMITED = 'rate_limited';
    public const ERROR = 'error';

    public function __construct(
        private readonly BackendClient $client,
        private readonly LicenseService $license,
    ) {
    }

    /**
     * @param array<string, mixed> $body
     *
     * @return array{outcome: string, status: int, body: array<string, mixed>}
     */
    public function call(string $path, array $body = [], int $timeout = 10, int $maxDuration = 30, bool $refreshToken = true): array
    {
        $token = $this->license->accessToken(false, $refreshToken);
        if ($token === null) {
            return ['outcome' => self::UNLICENSED, 'status' => 0, 'body' => []];
        }
        $response = $this->client->post($path, $body, $token, $timeout, $maxDuration);
        if ($refreshToken && $this->retryable($response)) {
            $token = $this->license->accessToken(true);
            if ($token === null) {
                return ['outcome' => self::UNLICENSED, 'status' => $response['status'], 'body' => []];
            }
            $response = $this->client->post($path, $body, $token, $timeout, $maxDuration);
        }

        return ['outcome' => $this->outcome($response), 'status' => $response['status'], 'body' => $response['body']];
    }

    /** @param array{status: int, body: array<string, mixed>} $response */
    private function retryable(array $response): bool
    {
        return $response['status'] === 401 || ($response['status'] === 403 && self::code($response) !== 'feature_not_in_plan');
    }

    /** @param array{status: int, body: array<string, mixed>} $response */
    private function outcome(array $response): string
    {
        return match (true) {
            $response['status'] >= 200 && $response['status'] < 300 => self::OK,
            $response['status'] === 403 && self::code($response) === 'feature_not_in_plan' => self::NOT_IN_PLAN,
            \in_array($response['status'], [401, 403], true) => self::UNLICENSED,
            $response['status'] === 429 => self::RATE_LIMITED,
            default => self::ERROR,
        };
    }

    /** @param array{status: int, body: array<string, mixed>} $response */
    private static function code(array $response): ?string
    {
        $code = $response['body']['error']['code'] ?? null;

        return \is_string($code) ? $code : null;
    }
}
