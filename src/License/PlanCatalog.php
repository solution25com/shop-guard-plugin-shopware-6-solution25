<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

final class PlanCatalog
{
    public const CACHE_KEY = 's25_guard25_plan_features';
    private const CACHE_SECONDS = 3600;
    private const RETRY_SECONDS = 300;
    private const PRODUCT = LicenseService::PRODUCT;
    private const MAX_PLANS = 12;
    private const MAX_FEATURES = 64;
    private const MAX_TEXT = 128;

    public function __construct(
        private readonly BackendClient $client,
        private readonly CacheInterface $cache,
    ) {
    }

    /** @return array{available: bool, features: list<array{id: string, name: array{en: string, de: string}}>} */
    public function get(): array
    {
        try {
            $cached = $this->cache->get(self::CACHE_KEY, function (ItemInterface $item): array {
                $catalog = $this->fetch();
                $item->expiresAfter($catalog['available'] ? self::CACHE_SECONDS : self::RETRY_SECONDS);

                return $catalog;
            });
        } catch (\Throwable) {
            $cached = $this->fetch();
        }

        return \is_array($cached) && \is_bool($cached['available'] ?? null) && \is_array($cached['features'] ?? null) ? $cached : self::unavailable();
    }

    /**
     * @param array<string, mixed> $body
     * @return array{available: bool, features: list<array{id: string, name: array{en: string, de: string}}>}
     */
    public static function normalize(array $body): array
    {
        $product = null;
        foreach (\is_array($body['products'] ?? null) ? $body['products'] : [] as $entry) {
            if (\is_array($entry) && ($entry['id'] ?? null) === self::PRODUCT) {
                $product = $entry;
                break;
            }
        }
        $included = [];
        foreach (\is_array($product['plans'] ?? null) ? \array_slice($product['plans'], 0, self::MAX_PLANS) : [] as $plan) {
            if (\is_array($plan) && \is_array($plan['features'] ?? null)) {
                $included = [...$included, ...array_filter($plan['features'], '\is_string')];
            }
        }
        if ($included === []) {
            return self::unavailable();
        }
        $names = [];
        foreach (\is_array($body['features'] ?? null) ? \array_slice($body['features'], 0, self::MAX_FEATURES) : [] as $feature) {
            if (\is_array($feature) && \is_string($feature['id'] ?? null)) {
                $names[$feature['id']] = self::localized($feature['name'] ?? null);
            }
        }
        $features = [];
        foreach (array_intersect(Feature::ALL, $included) as $id) {
            $features[] = ['id' => $id, 'name' => $names[$id] ?? ['en' => '', 'de' => '']];
        }

        return ['available' => true, 'features' => $features];
    }

    /** @return array{available: bool, features: list<array{id: string, name: array{en: string, de: string}}>} */
    private function fetch(): array
    {
        $response = $this->client->get('/v1/catalog');

        return $response['status'] === 200 ? self::normalize($response['body']) : self::unavailable();
    }

    /** @return array{available: bool, features: list<array{id: string, name: array{en: string, de: string}}>} */
    private static function unavailable(): array
    {
        return ['available' => false, 'features' => []];
    }

    /** @return array{en: string, de: string} */
    private static function localized(mixed $value): array
    {
        $value = \is_array($value) ? $value : [];

        return ['en' => self::text($value['en'] ?? null), 'de' => self::text($value['de'] ?? null)];
    }

    private static function text(mixed $value): string
    {
        if (!\is_string($value)) {
            return '';
        }
        $clean = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value));

        return mb_substr($clean, 0, self::MAX_TEXT);
    }
}
