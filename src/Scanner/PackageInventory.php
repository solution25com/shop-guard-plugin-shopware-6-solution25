<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

/**
 * @phpstan-type Package array{name: string, version: string, path: string, source: array{owner: string, repo: string, reference: string}}
 */
final class PackageInventory
{
    public const INSTALLED_JSON = 'vendor/composer/installed.json';
    private const NAME = '/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/';
    private const SEGMENT = '[A-Za-z0-9_.-]{1,100}';

    /** @var array<string, Package>|null */
    private ?array $packages = null;

    private ?string $fingerprint = null;

    public function __construct(private readonly string $projectDir)
    {
    }

    /** @return array<string, Package> keyed by install path */
    public function packages(): array
    {
        $file = $this->projectDir . '/' . self::INSTALLED_JSON;
        clearstatcache(true, $file);
        $fingerprint = is_file($file) ? filemtime($file) . ':' . filesize($file) : 'missing';
        if ($this->packages !== null && $this->fingerprint === $fingerprint) {
            return $this->packages;
        }
        $this->fingerprint = $fingerprint;
        $this->packages = $fingerprint === 'missing' ? [] : self::parse((string) @file_get_contents($file));

        return $this->packages;
    }

    public function packagePathOf(string $relativePath): ?string
    {
        $packages = $this->packages();
        $directory = \dirname($relativePath);
        while ($directory !== '.' && $directory !== '' && $directory !== '/') {
            if (isset($packages[$directory])) {
                return $directory;
            }
            $directory = \dirname($directory);
        }

        return null;
    }

    /** @return Package|null */
    public function package(string $installPath): ?array
    {
        return $this->packages()[$installPath] ?? null;
    }

    /** @return array<string, Package> */
    public static function parse(string $json): array
    {
        $data = json_decode($json, true);
        if (!\is_array($data)) {
            return [];
        }
        $list = \is_array($data['packages'] ?? null) ? $data['packages'] : (array_is_list($data) ? $data : []);

        $packages = [];
        foreach ($list as $package) {
            $parsed = \is_array($package) ? self::githubPackage($package) : null;
            if ($parsed !== null) {
                $packages[$parsed['path']] = $parsed;
            }
        }

        return $packages;
    }

    /**
     * @param array<mixed> $package
     *
     * @return Package|null
     */
    private static function githubPackage(array $package): ?array
    {
        $name = $package['name'] ?? null;
        $version = $package['version'] ?? null;
        $dist = $package['dist'] ?? null;
        if (!\is_string($name) || \strlen($name) > 200 || preg_match(self::NAME, $name) !== 1 || !\is_string($version)
            || !\is_array($dist) || ($dist['type'] ?? null) !== 'zip' || !\is_string($dist['url'] ?? null)) {
            return null;
        }

        $segment = self::SEGMENT;
        if (preg_match('#^https://api\.github\.com/repos/(' . $segment . ')/(' . $segment . ')/zipball/([^/?\#]+)$#', $dist['url'], $match) !== 1
            && preg_match('#^https://codeload\.github\.com/(' . $segment . ')/(' . $segment . ')/[^?\#]*?([^/?\#]+)$#', $dist['url'], $match) !== 1) {
            return null;
        }
        $reference = \is_string($dist['reference'] ?? null) ? strtolower($dist['reference']) : strtolower($match[3]);
        if (preg_match('/^[0-9a-f]{40}$/', $reference) !== 1 || \in_array($match[1], ['.', '..'], true) || \in_array($match[2], ['.', '..'], true)) {
            return null;
        }

        $version = preg_match('/^v\d/', $version) === 1 ? substr($version, 1) : $version;
        $installPath = \is_string($package['install-path'] ?? null) ? $package['install-path'] : '../' . $name;
        $path = self::normalize('vendor/composer/' . $installPath);
        if ($version === '' || \strlen($version) > 64 || $path === null) {
            return null;
        }

        return [
            'name' => $name,
            'version' => $version,
            'path' => $path,
            'source' => ['owner' => $match[1], 'repo' => $match[2], 'reference' => $reference],
        ];
    }

    private static function normalize(string $path): ?string
    {
        if (str_contains($path, "\0") || str_contains($path, '\\')) {
            return null;
        }
        $segments = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                if ($segments === []) {
                    return null;
                }
                array_pop($segments);
                continue;
            }
            $segments[] = $segment;
        }
        $normalized = implode('/', $segments);

        return $normalized === '' || \strlen($normalized) > 1024 ? null : $normalized;
    }
}
