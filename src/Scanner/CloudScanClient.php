<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Solu1Guard25\Cloud\CloudClient;

/**
 * @phpstan-type FileFinding array{id: string, severity: string, rule: ?string, name: ?string, excerpt: ?string, package: ?string}
 * @phpstan-type FileResult array{verified: bool, needContent: bool, findings: list<FileFinding>}
 * @phpstan-type SiteFinding array{id: string, severity: string, key: string, item: ?string, itemType: ?string, params: array<string, string>}
 */
final class CloudScanClient
{
    public const FILES_PATH = '/v1/sw/scan/files';
    public const SITE_PATH = '/v1/sw/scan/site';
    public const MAX_FILES = 500;
    public const MAX_PACKAGES = 100;
    public const MAX_FILE_CONTENT_BYTES = 5 * 1024 * 1024;
    public const MAX_REQUEST_CONTENT_BYTES = 8 * 1024 * 1024;
    private const SEVERITIES = ['critical', 'high', 'medium', 'low'];
    private const FINDING_ID = '/^[a-z][a-z0-9_]{0,40}(\.[a-z0-9_]{1,60}){1,3}$/';

    public function __construct(private readonly CloudClient $cloud)
    {
    }

    /**
     * @param list<array<string, mixed>> $packages
     * @param list<array<string, mixed>> $files
     *
     * @return array{outcome: string, rulesVersion: ?string, coverage: list<array{code: string, package: ?string}>, files: array<string, FileResult>}
     */
    public function files(array $packages, array $files): array
    {
        $response = $this->cloud->call(self::FILES_PATH, ['packages' => $packages, 'files' => $files], 30, 120);
        if ($response['outcome'] !== CloudClient::OK) {
            return ['outcome' => $response['outcome'], 'rulesVersion' => null, 'coverage' => [], 'files' => []];
        }
        $body = $response['body'];
        $requested = array_fill_keys(array_map(static fn (array $file): string => (string) $file['path'], $files), true);

        $results = [];
        foreach (\is_array($body['files'] ?? null) ? $body['files'] : [] as $file) {
            if (!\is_array($file) || !\is_string($file['path'] ?? null) || !isset($requested[$file['path']])) {
                continue;
            }
            $findings = [];
            foreach (\is_array($file['findings'] ?? null) ? $file['findings'] : [] as $finding) {
                $parsed = self::fileFinding($finding);
                if ($parsed !== null) {
                    $findings[] = $parsed;
                }
            }
            $results[$file['path']] = [
                'verified' => ($file['verified'] ?? false) === true,
                'needContent' => ($file['needContent'] ?? false) === true,
                'findings' => $findings,
            ];
        }

        $coverage = [];
        foreach (\is_array($body['coverage'] ?? null) ? $body['coverage'] : [] as $entry) {
            if (\is_array($entry) && \is_string($entry['code'] ?? null) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $entry['code']) === 1) {
                $coverage[] = ['code' => $entry['code'], 'package' => self::packageName($entry['package'] ?? null)];
            }
        }
        $version = $body['rulesVersion'] ?? null;

        return [
            'outcome' => CloudClient::OK,
            'rulesVersion' => \is_string($version) && preg_match('/^[A-Za-z0-9_.:-]{1,64}$/', $version) === 1 ? $version : null,
            'coverage' => $coverage,
            'files' => $results,
        ];
    }

    /**
     * @param array<string, mixed> $facts
     *
     * @return array{outcome: string, findings: list<SiteFinding>}
     */
    public function site(array $facts): array
    {
        $response = $this->cloud->call(self::SITE_PATH, $facts, 15, 60);
        if ($response['outcome'] !== CloudClient::OK) {
            return ['outcome' => $response['outcome'], 'findings' => []];
        }
        if (!\is_array($response['body']['findings'] ?? null)) {
            return ['outcome' => CloudClient::ERROR, 'findings' => []];
        }

        $findings = [];
        foreach ($response['body']['findings'] as $finding) {
            if (!\is_array($finding) || !self::validId($finding['id'] ?? null) || !\in_array($finding['severity'] ?? null, self::SEVERITIES, true)
                || !\is_string($finding['key'] ?? null) || $finding['key'] === '' || mb_strlen($finding['key']) > 1100) {
                continue;
            }
            $params = [];
            foreach (\is_array($finding['params'] ?? null) ? $finding['params'] : [] as $name => $value) {
                if (\is_string($name) && preg_match('/^[A-Za-z][A-Za-z0-9_]{0,31}$/', $name) === 1 && \is_string($value)) {
                    $params[$name] = self::line($value, 1024);
                }
            }
            $findings[] = [
                'id' => (string) $finding['id'],
                'severity' => (string) $finding['severity'],
                'key' => $finding['key'],
                'item' => \is_string($finding['item'] ?? null) ? self::line($finding['item'], 1024) : null,
                'itemType' => \is_string($finding['itemType'] ?? null) && preg_match('/^[a-z_]{1,32}$/', $finding['itemType']) === 1 ? $finding['itemType'] : null,
                'params' => $params,
            ];
        }

        return ['outcome' => CloudClient::OK, 'findings' => $findings];
    }

    public static function unavailable(string $outcome, string $prefix): StageResult
    {
        return match ($outcome) {
            CloudClient::NOT_IN_PLAN => StageResult::skipped(ScanService::NOT_IN_PLAN),
            CloudClient::UNLICENSED => StageResult::failed($prefix . 'guard25 license inactive or license service unreachable'),
            CloudClient::RATE_LIMITED => StageResult::failed($prefix . 'too many checks in the last hour, try again later'),
            default => StageResult::failed($prefix . 'the guard25 service could not be reached'),
        };
    }

    /** @return FileFinding|null */
    private static function fileFinding(mixed $finding): ?array
    {
        if (!\is_array($finding) || !self::validId($finding['id'] ?? null) || !\in_array($finding['severity'] ?? null, self::SEVERITIES, true)) {
            return null;
        }
        $rule = $finding['rule'] ?? null;

        return [
            'id' => (string) $finding['id'],
            'severity' => (string) $finding['severity'],
            'rule' => \is_string($rule) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $rule) === 1 ? $rule : null,
            'name' => \is_string($finding['name'] ?? null) && trim($finding['name']) !== '' ? self::line($finding['name'], 200) : null,
            'excerpt' => \is_string($finding['excerpt'] ?? null) ? self::line($finding['excerpt'], 160) : null,
            'package' => self::packageName($finding['package'] ?? null),
        ];
    }

    private static function validId(mixed $id): bool
    {
        return \is_string($id) && preg_match(self::FINDING_ID, $id) === 1;
    }

    private static function packageName(mixed $name): ?string
    {
        return \is_string($name) && \strlen($name) <= 200 && preg_match('/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/', $name) === 1 ? $name : null;
    }

    private static function line(string $value, int $length): string
    {
        return mb_substr(trim((string) preg_replace('/\s+/u', ' ', mb_scrub($value))), 0, $length);
    }
}
