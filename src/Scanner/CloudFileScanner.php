<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Solu1Guard25\Cloud\CloudClient;

/**
 * @phpstan-import-type FileFinding from CloudScanClient
 * @phpstan-type Descriptor array{path: string, size: int, md5: string, sha256: string, unknownJs: bool}
 * @phpstan-type Verdict array{verified: bool, sha256: string, findings: list<FileFinding>}
 * @phpstan-type Outcome array{outcome: string, rulesVersion: ?string, unavailablePackages: list<string>, results: array<string, Verdict>, unknown: list<string>}
 */
final class CloudFileScanner
{
    public function __construct(
        private readonly CloudScanClient $client,
        private readonly PackageInventory $packages,
        private readonly FileScope $scope,
    ) {
    }

    /**
     * @param array<string, bool> $files relative path => unknownJs
     *
     * @return Outcome
     */
    public function scan(array $files): array
    {
        $outcome = ['outcome' => CloudClient::OK, 'rulesVersion' => null, 'unavailablePackages' => [], 'results' => [], 'unknown' => []];

        $descriptors = [];
        foreach ($files as $path => $unknownJs) {
            $descriptor = $this->describe((string) $path, $unknownJs);
            if ($descriptor !== null) {
                $descriptors[] = $descriptor;
            } else {
                $outcome['unknown'][] = (string) $path;
            }
        }

        $done = [];
        foreach ($this->partition($descriptors) as [$packages, $chunk]) {
            $response = $this->client->files($packages, $chunk);
            if ($response['outcome'] !== CloudClient::OK) {
                return $this->failed($outcome, $response['outcome'], $descriptors, $done);
            }
            $this->absorb($outcome, $response);

            $needContent = [];
            foreach ($chunk as $descriptor) {
                $result = $response['files'][$descriptor['path']] ?? null;
                if ($result === null) {
                    $outcome['unknown'][] = $descriptor['path'];
                } elseif ($result['needContent']) {
                    $needContent[] = $descriptor;
                } else {
                    $outcome['results'][$descriptor['path']] = ['verified' => $result['verified'], 'sha256' => $descriptor['sha256'], 'findings' => $result['findings']];
                }
                $done[$descriptor['path']] = true;
            }

            $failure = $this->sendContent($outcome, $needContent);
            if ($failure !== null) {
                return $this->failed($outcome, $failure, $descriptors, $done);
            }
        }
        $outcome['unknown'] = array_values(array_unique($outcome['unknown']));
        $outcome['unavailablePackages'] = array_values(array_unique($outcome['unavailablePackages']));

        return $outcome;
    }

    /**
     * @param Outcome $outcome
     * @param list<Descriptor> $descriptors
     */
    private function sendContent(array &$outcome, array $descriptors): ?string
    {
        $batch = [];
        $bytes = 0;
        foreach ($descriptors as $descriptor) {
            $content = $descriptor['size'] <= CloudScanClient::MAX_FILE_CONTENT_BYTES ? @file_get_contents($this->scope->absolute($descriptor['path'])) : false;
            if (!\is_string($content) || \strlen($content) > CloudScanClient::MAX_FILE_CONTENT_BYTES) {
                $outcome['unknown'][] = $descriptor['path'];
                continue;
            }
            if ($batch !== [] && ($bytes + \strlen($content) > CloudScanClient::MAX_REQUEST_CONTENT_BYTES || \count($batch) >= CloudScanClient::MAX_FILES)) {
                $failure = $this->sendContentBatch($outcome, $batch);
                if ($failure !== null) {
                    return $failure;
                }
                $batch = [];
                $bytes = 0;
            }
            $bytes += \strlen($content);
            $batch[] = [
                'path' => $descriptor['path'], 'size' => \strlen($content), 'md5' => md5($content), 'sha256' => hash('sha256', $content),
                'unknownJs' => $descriptor['unknownJs'], 'content' => base64_encode($content),
            ];
        }

        return $batch === [] ? null : $this->sendContentBatch($outcome, $batch);
    }

    /**
     * @param Outcome $outcome
     * @param list<array{path: string, size: int, md5: string, sha256: string, unknownJs: bool, content: string}> $batch
     */
    private function sendContentBatch(array &$outcome, array $batch): ?string
    {
        $response = $this->client->files($this->packagesFor(array_column($batch, 'path')), $batch);
        if ($response['outcome'] !== CloudClient::OK) {
            foreach ($batch as $file) {
                $outcome['unknown'][] = $file['path'];
            }

            return $response['outcome'];
        }
        $this->absorb($outcome, $response);
        foreach ($batch as $file) {
            $result = $response['files'][$file['path']] ?? null;
            if ($result === null || $result['needContent']) {
                $outcome['unknown'][] = $file['path'];
                continue;
            }
            $outcome['results'][$file['path']] = ['verified' => $result['verified'], 'sha256' => $file['sha256'], 'findings' => $result['findings']];
        }

        return null;
    }

    /**
     * @param Outcome $outcome
     * @param array{rulesVersion: ?string, coverage: list<array{code: string, package: ?string}>} $response
     */
    private function absorb(array &$outcome, array $response): void
    {
        $outcome['rulesVersion'] ??= $response['rulesVersion'];
        foreach ($response['coverage'] as $entry) {
            if ($entry['code'] === 'package_checksums_unavailable' && $entry['package'] !== null) {
                $outcome['unavailablePackages'][] = $entry['package'];
            }
        }
    }

    /**
     * @param Outcome $outcome
     * @param list<Descriptor> $descriptors
     * @param array<string, true> $done
     *
     * @return Outcome
     */
    private function failed(array $outcome, string $reason, array $descriptors, array $done): array
    {
        foreach ($descriptors as $descriptor) {
            if (!isset($done[$descriptor['path']])) {
                $outcome['unknown'][] = $descriptor['path'];
            }
        }
        $outcome['outcome'] = $reason;
        $outcome['unknown'] = array_values(array_unique($outcome['unknown']));
        $outcome['unavailablePackages'] = array_values(array_unique($outcome['unavailablePackages']));

        return $outcome;
    }

    /** @return Descriptor|null */
    private function describe(string $path, bool $unknownJs): ?array
    {
        $file = $this->scope->absolute($path);
        if (!is_file($file) || is_link($file)) {
            return null;
        }
        $size = (int) @filesize($file);
        if ($size <= CloudScanClient::MAX_FILE_CONTENT_BYTES) {
            $content = @file_get_contents($file);
            if (!\is_string($content)) {
                return null;
            }

            return ['path' => $path, 'size' => \strlen($content), 'md5' => md5($content), 'sha256' => hash('sha256', $content), 'unknownJs' => $unknownJs];
        }
        $md5 = @hash_file('md5', $file);
        $sha256 = @hash_file('sha256', $file);

        return \is_string($md5) && \is_string($sha256) ? ['path' => $path, 'size' => $size, 'md5' => $md5, 'sha256' => $sha256, 'unknownJs' => $unknownJs] : null;
    }

    /**
     * @param list<Descriptor> $descriptors
     *
     * @return list<array{0: list<array<string, mixed>>, 1: list<Descriptor>}>
     */
    private function partition(array $descriptors): array
    {
        $grouped = [];
        foreach ($descriptors as $descriptor) {
            $grouped[$this->packages->packagePathOf($descriptor['path']) ?? ''][] = $descriptor;
        }
        ksort($grouped, \SORT_STRING);

        $chunks = [];
        $files = [];
        $packages = [];
        foreach ($grouped as $packagePath => $group) {
            foreach ($group as $descriptor) {
                $needsPackage = $packagePath !== '' && !isset($packages[$packagePath]);
                if ($files !== [] && (\count($files) >= CloudScanClient::MAX_FILES || ($needsPackage && \count($packages) >= CloudScanClient::MAX_PACKAGES))) {
                    $chunks[] = [array_values($packages), $files];
                    $files = [];
                    $packages = [];
                    $needsPackage = $packagePath !== '';
                }
                if ($needsPackage) {
                    $package = $this->packages->package($packagePath);
                    if ($package !== null) {
                        $packages[$packagePath] = $package;
                    }
                }
                $files[] = $descriptor;
            }
        }
        if ($files !== []) {
            $chunks[] = [array_values($packages), $files];
        }

        return $chunks;
    }

    /**
     * @param list<string> $paths
     *
     * @return list<array<string, mixed>>
     */
    private function packagesFor(array $paths): array
    {
        $packages = [];
        foreach ($paths as $path) {
            $packagePath = $this->packages->packagePathOf($path);
            $package = $packagePath !== null ? $this->packages->package($packagePath) : null;
            if ($package !== null) {
                $packages[$packagePath] = $package;
            }
        }

        return \array_slice(array_values($packages), 0, CloudScanClient::MAX_PACKAGES);
    }
}
