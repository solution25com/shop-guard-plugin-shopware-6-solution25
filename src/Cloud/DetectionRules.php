<?php declare(strict_types=1);

namespace Solu1Guard25\Cloud;

use Solu1Guard25\License\AccessToken;
use Solu1Guard25\License\InstallationId;
use Solu1Guard25\License\LicenseSettings;
use Solu1Guard25\Monitoring\SecurityState;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final class DetectionRules
{
    public const STATE_KEY = 'detection_rules';
    private const CACHE_KEY = 's25_guard25_detection_rules';
    private const CACHE_SECONDS = 3600;
    public const REFRESH_SECONDS = 86400;
    public const VIRTUAL_PATCH_REFRESH_SECONDS = 21600;
    private const MAX_VIRTUAL_PATCHES = 200;
    private const SEVERITIES = ['critical', 'high', 'medium', 'low'];
    private const SIGNING_PREFIX = 'rules.v1.';

    /** @var array<string, mixed>|null */
    private ?array $memo = null;

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly SecurityState $state,
        private readonly LicenseSettings $settings,
        private readonly InstallationId $installation,
        private readonly CacheInterface $cache,
    ) {
    }

    public function refreshDue(int $seconds = self::REFRESH_SECONDS): bool
    {
        $stored = $this->stored();
        if ($stored === null || $this->verify($stored) === null) {
            return true;
        }

        return time() - (int) ($stored['fetchedAt'] ?? 0) >= $seconds;
    }

    public function refresh(): bool
    {
        $response = $this->cloud->call('/v1/rules');
        if ($response['outcome'] !== CloudClient::OK) {
            return false;
        }
        $signed = [
            'bundle' => $response['body']['bundle'] ?? null,
            'signature' => $response['body']['signature'] ?? null,
            'kid' => \is_string($response['body']['kid'] ?? null) ? $response['body']['kid'] : null,
            'fetchedAt' => time(),
        ];
        if ($this->verify($signed) === null) {
            return false;
        }
        $this->state->set(self::STATE_KEY, $signed);
        $this->forget();

        return true;
    }

    public function ensure(): void
    {
        if ($this->document() === null || $this->refreshDue()) {
            $this->refresh();
        }
    }

    public function forget(): void
    {
        $this->memo = null;
        try {
            $this->cache->delete(self::CACHE_KEY);
        } catch (\Throwable) {
        }
    }

    public function version(): ?string
    {
        $version = $this->document()['version'] ?? null;

        return \is_string($version) ? $version : null;
    }

    /** @return array{paths: array<string, string>, userAgents: ?string}|null */
    public function probes(): ?array
    {
        $probes = $this->document()['probes'] ?? null;

        return \is_array($probes) && ($probes['paths'] !== [] || $probes['userAgents'] !== null) ? $probes : null;
    }

    /**
     * @return list<array{id: string, title: string, cve: ?string, severity: string, methods: list<string>, path: string, query: ?string, body: ?string, headers: array<string, string>}>
     */
    public function virtualPatches(): array
    {
        $patches = $this->document()['vpatches'] ?? null;

        return \is_array($patches) ? $patches : [];
    }

    /** @return array<string, mixed>|null */
    private function document(): ?array
    {
        if ($this->memo === null) {
            try {
                $cached = $this->cache->get(self::CACHE_KEY, function (ItemInterface $item): array {
                    $item->expiresAfter(self::CACHE_SECONDS);
                    $stored = $this->stored();
                    $document = $stored === null ? null : $this->verify($stored);

                    return $document === null ? ['missing' => true] : self::sanitize($document);
                });
            } catch (\Throwable) {
                $stored = $this->stored();
                $document = $stored === null ? null : $this->verify($stored);
                $cached = $document === null ? ['missing' => true] : self::sanitize($document);
            }
            $this->memo = \is_array($cached) ? $cached : ['missing' => true];
        }
        if (isset($this->memo['missing']) || (int) ($this->memo['exp'] ?? 0) <= time()) {
            return null;
        }

        return $this->memo;
    }

    /** @return array<string, mixed>|null */
    private function stored(): ?array
    {
        try {
            $stored = $this->state->get(self::STATE_KEY);
        } catch (\Throwable) {
            return null;
        }

        return \is_array($stored) ? $stored : null;
    }

    /**
     * @param array<string, mixed> $signed
     *
     * @return array<string, mixed>|null
     */
    private function verify(array $signed): ?array
    {
        $bundle = $signed['bundle'] ?? null;
        $signature = $signed['signature'] ?? null;
        $instanceId = $this->installation->get();
        if (!\is_string($bundle) || !\is_string($signature) || $instanceId === null) {
            return null;
        }
        $key = base64_decode($this->settings->publicKey(), true);
        $rawSignature = AccessToken::base64Url($signature);
        $json = AccessToken::base64Url($bundle);
        if ($key === false || \strlen($key) !== \SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $rawSignature === null
            || \strlen($rawSignature) !== \SODIUM_CRYPTO_SIGN_BYTES || $json === null) {
            return null;
        }
        if (!sodium_crypto_sign_verify_detached($rawSignature, self::SIGNING_PREFIX . $bundle, $key)) {
            return null;
        }
        $document = json_decode($json, true);
        if (!\is_array($document) || ($document['v'] ?? null) !== 1 || !\is_string($document['sid'] ?? null)
            || !hash_equals($instanceId, $document['sid']) || !\is_int($document['exp'] ?? null) || $document['exp'] <= time()) {
            return null;
        }

        return $document;
    }

    /**
     * @param array<string, mixed> $document
     *
     * @return array<string, mixed>
     */
    private static function sanitize(array $document): array
    {
        $probes = null;
        if (\is_array($document['probes'] ?? null)) {
            $paths = [];
            foreach (\is_array($document['probes']['paths'] ?? null) ? $document['probes']['paths'] : [] as $name => $pattern) {
                if (\is_string($name) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $name) === 1 && self::validPattern($pattern)) {
                    $paths[$name] = $pattern;
                }
            }
            $agents = $document['probes']['userAgents'] ?? null;
            $probes = ['paths' => $paths, 'userAgents' => self::validPattern($agents) ? $agents : null];
        }

        return [
            'version' => \is_string($document['version'] ?? null) ? mb_substr($document['version'], 0, 64) : null,
            'exp' => (int) $document['exp'],
            'probes' => $probes,
            'vpatches' => self::virtualPatchList($document['vpatches'] ?? null),
        ];
    }

    /** @return list<array<string, mixed>> */
    private static function virtualPatchList(mixed $patches): array
    {
        $list = [];
        foreach (\is_array($patches) ? \array_slice(array_values($patches), 0, self::MAX_VIRTUAL_PATCHES) : [] as $patch) {
            $parsed = \is_array($patch) ? self::virtualPatch($patch) : null;
            if ($parsed !== null) {
                $list[] = $parsed;
            }
        }

        return $list;
    }

    /**
     * @param array<mixed> $patch
     *
     * @return array<string, mixed>|null
     */
    private static function virtualPatch(array $patch): ?array
    {
        $id = $patch['id'] ?? null;
        $path = $patch['path'] ?? null;
        if (!\is_string($id) || preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/D', $id) !== 1 || !self::patchPattern($path)) {
            return null;
        }
        $methods = [];
        foreach (\is_array($patch['methods'] ?? null) ? $patch['methods'] : [] as $method) {
            if (!\is_string($method) || preg_match('/^[A-Za-z]{1,16}$/D', $method) !== 1) {
                return null;
            }
            $methods[] = strtoupper($method);
        }
        $optional = [];
        foreach (['query', 'body'] as $name) {
            $value = $patch[$name] ?? null;
            if ($value !== null && !self::patchPattern($value)) {
                return null;
            }
            $optional[$name] = $value;
        }
        $headers = [];
        foreach (\is_array($patch['headers'] ?? null) ? $patch['headers'] : [] as $name => $pattern) {
            if ($pattern === null) {
                continue;
            }
            if (!\is_string($name) || preg_match('/^[a-z0-9][a-z0-9-]{0,63}$/D', $name) !== 1 || !self::patchPattern($pattern) || \count($headers) >= 20) {
                return null;
            }
            $headers[$name] = $pattern;
        }
        $cve = $patch['cve'] ?? null;
        $title = $patch['title'] ?? null;

        return [
            'id' => $id,
            'title' => \is_string($title) ? mb_substr(trim($title), 0, 200) : $id,
            'cve' => \is_string($cve) && preg_match('/^CVE-\d{4}-\d{4,}$/D', $cve) === 1 ? $cve : null,
            'severity' => \in_array($patch['severity'] ?? null, self::SEVERITIES, true) ? $patch['severity'] : 'high',
            'methods' => array_values(array_unique($methods)),
            'path' => $path,
            'query' => $optional['query'],
            'body' => $optional['body'],
            'headers' => $headers,
        ];
    }

    private static function patchPattern(mixed $pattern): bool
    {
        return \is_string($pattern) && \strlen($pattern) <= 2000 && preg_match('/^#.+#[imsxu]*$/sD', $pattern) === 1;
    }

    private static function validPattern(mixed $pattern): bool
    {
        return \is_string($pattern) && $pattern !== '' && \strlen($pattern) <= 4000 && @preg_match($pattern, '') !== false;
    }
}
