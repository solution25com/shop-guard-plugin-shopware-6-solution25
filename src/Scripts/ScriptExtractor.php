<?php declare(strict_types=1);

namespace Solu1Guard25\Scripts;

final class ScriptExtractor
{
    public const MAX_SCRIPTS = 200;
    public const MAX_INLINE = 200;
    private const MAX_SRC = 2048;
    private const EXECUTABLE_TYPES = ['', 'module', 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'application/x-ecmascript', 'application/x-javascript', 'text/javascript1.0', 'text/javascript1.1', 'text/javascript1.2', 'text/javascript1.3', 'text/javascript1.4', 'text/javascript1.5', 'text/jscript', 'text/livescript', 'text/x-ecmascript', 'text/x-javascript'];
    private const TOKENS = '/<!--.*?-->|<script\b([^>]*)>(.*?)<\/script[\s\/>]/is';
    private const ATTRIBUTE = '/([^\s"\'=<>\/`]+)(?:\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+)))?/';

    /** @return array{scripts: list<array{src: string, integrity: bool}>, inline: list<string>}|null */
    public static function extract(string $html, string $pageUrl): ?array
    {
        if (preg_match_all(self::TOKENS, $html, $matches, \PREG_SET_ORDER) === false) {
            return null;
        }
        $scripts = [];
        $inline = [];
        foreach ($matches as $match) {
            if (!isset($match[1]) || str_starts_with($match[0], '<!--')) {
                continue;
            }
            $attributes = self::attributes($match[1]);
            $type = strtolower(trim(html_entity_decode($attributes['type'] ?? '', \ENT_QUOTES | \ENT_HTML5, 'UTF-8')));
            if (!\in_array($type, self::EXECUTABLE_TYPES, true)) {
                continue;
            }
            if (\array_key_exists('src', $attributes)) {
                $src = self::resolve(trim(html_entity_decode($attributes['src'], \ENT_QUOTES | \ENT_HTML5, 'UTF-8')), $pageUrl);
                if ($src !== null && !isset($scripts[$src]) && \count($scripts) < self::MAX_SCRIPTS) {
                    $scripts[$src] = ['src' => $src, 'integrity' => trim($attributes['integrity'] ?? '') !== ''];
                }
                continue;
            }
            $hash = self::shapeHash($match[2] ?? '');
            if ($hash !== null && !isset($inline[$hash]) && \count($inline) < self::MAX_INLINE) {
                $inline[$hash] = $hash;
            }
        }

        return ['scripts' => array_values($scripts), 'inline' => array_values($inline)];
    }

    public static function shapeHash(string $code): ?string
    {
        $shape = preg_replace(
            ['/"(?:\\\\.|[^"\\\\])*"/', '/\'(?:\\\\.|[^\'\\\\])*\'/', '/`(?:\\\\.|[^`\\\\])*`/'],
            ['""', "''", '``'],
            $code,
        );
        if (!\is_string($shape)) {
            return null;
        }
        $shape = preg_replace('/\b\d+(?:\.\d+)?\b/', '0', $shape);
        $shape = \is_string($shape) ? preg_replace('/\s+/', '', $shape) : null;

        return \is_string($shape) && $shape !== '' ? hash('sha256', $shape) : null;
    }

    public static function resolve(string $src, string $pageUrl): ?string
    {
        if ($src === '' || preg_match('/[\x00-\x1F\x7F]/', $src) === 1) {
            return null;
        }
        $page = parse_url($pageUrl);
        if (!\is_array($page) || !isset($page['scheme'], $page['host'])) {
            return null;
        }
        $origin = strtolower($page['scheme']) . '://' . $page['host'] . (isset($page['port']) ? ':' . $page['port'] : '');
        $src = str_replace('\\', '/', $src);
        $resolved = match (true) {
            preg_match('/^[a-z][a-z0-9+.-]*:/i', $src) === 1 => $src,
            str_starts_with($src, '//') => strtolower($page['scheme']) . ':' . $src,
            str_starts_with($src, '/') => $origin . $src,
            str_starts_with($src, '?') || str_starts_with($src, '#') => $origin . ($page['path'] ?? '/') . $src,
            default => $origin . self::directory($page['path'] ?? '/') . $src,
        };
        $parts = parse_url($resolved);
        if (!\is_array($parts) || !\in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true) || !isset($parts['host'])
            || \strlen($resolved) > self::MAX_SRC) {
            return null;
        }
        $hash = strpos($resolved, '#');

        return $hash === false ? $resolved : substr($resolved, 0, $hash);
    }

    /** @return array<string, string> */
    private static function attributes(string $raw): array
    {
        $attributes = [];
        if (preg_match_all(self::ATTRIBUTE, $raw, $matches, \PREG_SET_ORDER) === false) {
            return [];
        }
        foreach ($matches as $match) {
            $name = strtolower($match[1]);
            if (!\array_key_exists($name, $attributes)) {
                $attributes[$name] = ($match[2] ?? '') . ($match[3] ?? '') . ($match[4] ?? '');
            }
        }

        return $attributes;
    }

    private static function directory(string $path): string
    {
        $slash = strrpos($path, '/');

        return $slash === false ? '/' : substr($path, 0, $slash + 1);
    }
}
