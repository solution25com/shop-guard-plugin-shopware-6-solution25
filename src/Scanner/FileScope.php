<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

final class FileScope
{
    public const PHP_EXTENSIONS = ['php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phps', 'inc'];

    public const ARCHIVE_EXTENSIONS = ['zip', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'rar', '7z'];

    /**
     * Raised whenever the watched set grows, so files that only became watched are recorded as the existing
     * state instead of being reported as new. 2: all JS under custom/. 3: archives.
     */
    public const VERSION = 3;

    private const ROOTS = ['bin', 'config', 'custom', 'files', 'public', 'src', 'vendor'];
    private const SKIP_DIRECTORIES = ['node_modules', '.git', '.svn', '.hg'];

    public function __construct(private readonly string $projectDir)
    {
    }

    public function absolute(string $relativePath): string
    {
        return $this->projectDir . '/' . $relativePath;
    }

    /**
     * @return \Generator<string, \SplFileInfo> relative path => file
     */
    public function watchedFiles(string $onlyUnder = ''): \Generator
    {
        foreach ($this->walk(self::ROOTS, $onlyUnder) as $relative => $file) {
            if (self::isWatched($relative)) {
                yield $relative => $file;
            }
        }
    }

    /**
     * @return \Generator<string, \SplFileInfo> compiled storefront/admin JS that must match an extension source
     */
    public function compiledPublicJs(): \Generator
    {
        foreach ($this->walk(['public/theme', 'public/bundles'], '') as $relative => $file) {
            if (strtolower($file->getExtension()) === 'js') {
                yield $relative => $file;
            }
        }
    }

    public static function isWatched(string $relative, int $version = self::VERSION): bool
    {
        $extension = strtolower(pathinfo($relative, \PATHINFO_EXTENSION));
        $name = basename($relative);

        if (\in_array($extension, self::PHP_EXTENSIONS, true)) {
            return true;
        }

        if ($version >= 3 && self::isArchive($relative) && !str_starts_with($relative, 'vendor/')) {
            return true;
        }

        if (str_starts_with($relative, 'public/')) {
            if ($name === '.htaccess' || $name === '.user.ini') {
                return true;
            }

            return $extension === 'js' && !str_starts_with($relative, 'public/theme/') && !str_starts_with($relative, 'public/bundles/');
        }

        if ($extension !== 'js') {
            return false;
        }

        return self::isExtensionJsSource($relative) || ($version >= 2 && str_starts_with($relative, 'custom/'));
    }

    public static function isArchive(string $relative): bool
    {
        return \in_array(strtolower(pathinfo($relative, \PATHINFO_EXTENSION)), self::ARCHIVE_EXTENSIONS, true);
    }

    public static function isExtensionJsSource(string $relative): bool
    {
        return str_contains($relative, '/Resources/app/storefront/dist/') || str_contains($relative, '/Resources/public/');
    }

    public static function isPhpExecutable(string $relative): bool
    {
        return \in_array(strtolower(pathinfo($relative, \PATHINFO_EXTENSION)), self::PHP_EXTENSIONS, true);
    }

    /**
     * @param list<string> $roots
     *
     * @return \Generator<string, \SplFileInfo>
     */
    private function walk(array $roots, string $onlyUnder): \Generator
    {
        $onlyUnder = trim($onlyUnder, '/');

        foreach ($roots as $root) {
            if ($onlyUnder !== '' && !str_starts_with($onlyUnder . '/', $root . '/') && !str_starts_with($root . '/', $onlyUnder . '/')) {
                continue;
            }

            $start = $onlyUnder !== '' && str_starts_with($onlyUnder . '/', $root . '/') ? $onlyUnder : $root;
            $directory = $this->projectDir . '/' . $start;
            if (!is_dir($directory)) {
                continue;
            }

            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveCallbackFilterIterator(
                    new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS),
                    static fn (\SplFileInfo $file): bool => !($file->isDir() && \in_array($file->getFilename(), self::SKIP_DIRECTORIES, true))
                ),
                \RecursiveIteratorIterator::LEAVES_ONLY,
                \RecursiveIteratorIterator::CATCH_GET_CHILD
            );

            /** @var \SplFileInfo $file */
            foreach ($iterator as $file) {
                if ($file->isFile() && !$file->isLink()) {
                    yield substr($file->getPathname(), \strlen($this->projectDir) + 1) => $file;
                }
            }
        }
    }
}
