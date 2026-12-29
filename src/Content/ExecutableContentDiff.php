<?php declare(strict_types=1);

namespace Solu1Guard25\Content;

use Solu1Guard25\Scanner\ContentTags;

final class ExecutableContentDiff
{
    /** @return list<string> */
    public static function added(string $old, string $new): array
    {
        if ($new === '' || $new === $old) {
            return [];
        }
        $before = [];
        foreach ($old === '' ? [] : ContentTags::extract($old) as $tag) {
            $before[self::normalize($tag)] = ($before[self::normalize($tag)] ?? 0) + 1;
        }
        $added = [];
        foreach (ContentTags::extract($new) as $tag) {
            $key = self::normalize($tag);
            if (($before[$key] ?? 0) > 0) {
                --$before[$key];
                continue;
            }
            $added[] = $tag;
        }

        return $added;
    }

    /**
     * @param list<string> $tags
     * @param list<string> $ownHosts
     * @return list<string>
     */
    public static function foreignHosts(array $tags, array $ownHosts): array
    {
        $hosts = [];
        foreach ($tags as $tag) {
            if (!preg_match_all('#\b(?:src|href|action|data)\s*=\s*["\']?\s*(?:https?:)?//([a-z0-9.\-]+)#i', $tag, $matches)) {
                continue;
            }
            foreach ($matches[1] as $host) {
                $host = strtolower(rtrim($host, '.'));
                if (!self::isOwn($host, $ownHosts) && !in_array($host, $hosts, true)) {
                    $hosts[] = $host;
                }
            }
        }

        return $hosts;
    }

    /** @param list<string> $ownHosts */
    private static function isOwn(string $host, array $ownHosts): bool
    {
        foreach ($ownHosts as $own) {
            if ($host === $own || str_ends_with($host, '.' . $own)) {
                return true;
            }
        }

        return false;
    }

    private static function normalize(string $tag): string
    {
        return strtolower((string) preg_replace('/\s+/', ' ', trim($tag)));
    }
}
