<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Solu1Guard25\Cloud\CloudClient;

final class CloudThreatClient
{
    public const STATUS_OK = 'ok';
    public const STATUS_UNLICENSED = 'unlicensed';
    public const STATUS_QUOTA = 'quota';
    public const STATUS_ERROR = 'error';
    public const VERDICT_PENDING = 'pending';
    public const VERDICT_UNKNOWN = 'unknown';
    public const BATCH_SIZE = 50;
    private const VERDICTS = ['clean', 'malicious', 'suspicious', 'unknown', 'pending'];

    public function __construct(
        private readonly CloudClient $cloud,
    ) {
    }

    /**
     * @param list<string> $hashes
     * @return array{status: string, results: array<string, array{verdict: string, malicious: int, suspicious: int}>}
     */
    public function check(array $hashes): array
    {
        $hashes = array_values(array_unique(array_filter($hashes, static fn (string $hash): bool => preg_match('/^[a-f0-9]{64}$/', $hash) === 1)));
        if ($hashes === []) {
            return ['status' => self::STATUS_OK, 'results' => []];
        }
        $response = $this->cloud->call('/v1/threat-check', ['hashes' => \array_slice($hashes, 0, self::BATCH_SIZE)]);

        return match ($response['outcome']) {
            CloudClient::OK => ['status' => self::STATUS_OK, 'results' => $this->results($response['body'])],
            CloudClient::RATE_LIMITED => ['status' => self::STATUS_QUOTA, 'results' => $this->results($response['body'])],
            CloudClient::UNLICENSED, CloudClient::NOT_IN_PLAN => ['status' => self::STATUS_UNLICENSED, 'results' => []],
            default => ['status' => self::STATUS_ERROR, 'results' => []],
        };
    }

    /**
     * @param array<string, mixed> $body
     * @return array<string, array{verdict: string, malicious: int, suspicious: int}>
     */
    private function results(array $body): array
    {
        $results = [];
        foreach (\is_array($body['results'] ?? null) ? $body['results'] : [] as $hash => $result) {
            if (!\is_string($hash) || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1 || !\is_array($result)
                || !\in_array($result['verdict'] ?? null, self::VERDICTS, true)) {
                continue;
            }
            $results[$hash] = [
                'verdict' => (string) $result['verdict'],
                'malicious' => max(0, (int) ($result['malicious'] ?? 0)),
                'suspicious' => max(0, (int) ($result['suspicious'] ?? 0)),
            ];
        }

        return $results;
    }
}
