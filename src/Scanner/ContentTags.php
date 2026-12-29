<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

final class ContentTags
{
    public const MAX_TAGS = 20;
    public const MAX_LENGTH = 6000;
    private const JSON_DEPTH = 32;

    private const PATTERNS = [
        '#<script\b[^>]*>.*?(?:</script\s*>|\z)#is',
        '#<iframe\b[^>]*>#i',
        '#<meta\b[^>]*http-equiv\s*=\s*["\']?\s*refresh[^>]*>#i',
        '#<[a-z][a-z0-9-]*\b[^>]*?[\s/"\']on[a-z]+\s*=[^>]*>#i',
        '#<[a-z][a-z0-9-]*\b[^>]*?javascript\s*:[^>]*>#i',
        '#javascript\s*:[^"\'<>\s]{0,400}#i',
    ];

    /** @return list<string> */
    public static function extract(string ...$values): array
    {
        $tags = [];
        foreach ($values as $value) {
            foreach (self::fromText(self::text($value)) as $tag) {
                if (!\in_array($tag, $tags, true)) {
                    $tags[] = $tag;
                }
                if (\count($tags) >= self::MAX_TAGS) {
                    return $tags;
                }
            }
        }

        return $tags;
    }

    /** @return list<string> */
    private static function fromText(string $text): array
    {
        if ($text === '') {
            return [];
        }

        $found = [];
        foreach (self::PATTERNS as $pattern) {
            if (@preg_match_all($pattern, $text, $matches, \PREG_OFFSET_CAPTURE) > 0) {
                foreach ($matches[0] as [$match, $offset]) {
                    $found[] = [$offset, \strlen($match), $match];
                }
            }
        }
        usort($found, static fn (array $a, array $b): int => [$a[0], -$a[1]] <=> [$b[0], -$b[1]]);

        $tags = [];
        $end = -1;
        foreach ($found as [$offset, $length, $fragment]) {
            if ($offset < $end) {
                continue;
            }
            $end = $offset + $length;
            $tags[] = mb_substr(mb_scrub($fragment), 0, self::MAX_LENGTH);
            if (\count($tags) >= self::MAX_TAGS) {
                break;
            }
        }

        return $tags;
    }

    private static function text(string $value): string
    {
        $trimmed = ltrim($value);
        if ($trimmed === '' || ($trimmed[0] !== '{' && $trimmed[0] !== '[' && $trimmed[0] !== '"')) {
            return $value;
        }
        try {
            $decoded = json_decode($value, true, self::JSON_DEPTH, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return $value;
        }
        if (\is_string($decoded)) {
            return $decoded;
        }
        if (!\is_array($decoded)) {
            return $value;
        }
        $strings = [];
        array_walk_recursive($decoded, static function (mixed $leaf) use (&$strings): void {
            if (\is_string($leaf) && $leaf !== '') {
                $strings[] = $leaf;
            }
        });

        return implode("\n", $strings);
    }
}
