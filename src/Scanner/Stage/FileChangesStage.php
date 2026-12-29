<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner\Stage;

use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Scanner\CloudFileScanner;
use Solu1Guard25\Scanner\FileBaseline;
use Solu1Guard25\Scanner\FileScope;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\StageResult;
use Solu1Guard25\Monitoring\SecurityState;

final class FileChangesStage implements ScanStageInterface
{
    private const SCOPE_VERSION_KEY = 'scan_file_scope_version';
    private const JS_UNCHECKED = 'the guard25 service did not return a result';
    private const UNREADABLE = 'check the file permissions; the next complete scan clears this';

    public function __construct(
        private readonly FileScope $scope,
        private readonly FileBaseline $baseline,
        private readonly SecurityState $state,
        private readonly CloudFileScanner $scanner,
    ) {
    }

    public static function getName(): string
    {
        return 'files';
    }

    public function runsIn(string $mode): bool
    {
        return true;
    }

    public function run(ScanRun $run): StageResult
    {
        $rows = $this->baseline->loadAll();
        $firstScan = $rows === [];
        $scopeVersion = $firstScan ? FileScope::VERSION : max(1, (int) $this->state->get(self::SCOPE_VERSION_KEY));
        $seen = [];
        $unreadable = [];
        $counts = ['watched' => 0, 'new' => 0, 'changed' => 0, 'deleted' => 0];

        foreach ($this->scope->watchedFiles() as $path => $file) {
            $pathHash = FileBaseline::pathHash($path);
            $seen[$pathHash] = true;

            $row = $rows[$pathHash] ?? null;
            $size = (int) $file->getSize();
            $mtime = (int) $file->getMTime();
            $refresh = $row === null || $run->isFull() || $row['current_sha256'] === null
                || (int) $row['size'] !== $size || (int) $row['mtime'] !== $mtime || (int) $row['missing'] === 1;

            $sha = !is_readable($file->getPathname()) ? false : ($refresh ? self::hash($file->getPathname()) : $row['current_sha256']);
            if (!\is_string($sha)) {
                $unreadable[(string) $path] = $pathHash;
                continue;
            }
            ++$counts['watched'];
            $newlyInScope = !$firstScan && $row === null && !FileScope::isWatched($path, $scopeVersion);
            if ($refresh) {
                $this->baseline->record($path, $sha, $size, $mtime, $newlyInScope, $firstScan);
            }

            if ($firstScan || $newlyInScope) {
                continue;
            }

            $accepted = $row['accepted_sha256'] ?? null;
            $isPhp = FileScope::isPhpExecutable($path);
            if ($accepted === null) {
                ++$counts['new'];
                $run->report('file_new', $isPhp ? 'high' : 'medium', $isPhp ? 'New PHP file' : 'New watched file', 'file', $pathHash, $path, ['sha256' => $sha]);
            } elseif ($accepted !== $sha) {
                ++$counts['changed'];
                $run->report('file_changed', $isPhp ? 'high' : 'medium', $isPhp ? 'PHP file was modified' : 'Watched file was modified', 'file', $pathHash, $path, ['sha256' => $sha]);
            }
        }
        $this->baseline->flush();

        $missing = [];
        $neverAccepted = [];
        foreach ($rows as $pathHash => $row) {
            if (isset($seen[$pathHash])) {
                continue;
            }
            if ($row['accepted_sha256'] === null) {
                $neverAccepted[] = $pathHash;
                continue;
            }
            $missing[] = $pathHash;
            ++$counts['deleted'];
            $run->report('file_deleted', 'low', 'Watched file was deleted', 'file', $pathHash, $row['path']);
        }
        $this->baseline->markMissing($missing);
        $this->baseline->deleteRows($neverAccepted);

        if ($scopeVersion !== FileScope::VERSION || $firstScan) {
            $this->state->set(self::SCOPE_VERSION_KEY, FileScope::VERSION);
        }

        $unchecked = $this->checkCompiledJs($run, $unreadable);
        foreach ($unreadable as $path => $pathHash) {
            $run->report('file_unreadable', 'medium', 'Watched file could not be read (not checked, unknown)', 'file', $pathHash, (string) $path);
        }

        return StageResult::done(\sprintf(
            '%d files watched%s%s%s',
            $counts['watched'],
            $firstScan ? ', snapshot created' : \sprintf(', %d new, %d changed, %d deleted', $counts['new'], $counts['changed'], $counts['deleted']),
            $unreadable === [] ? '' : \sprintf('; %d files could not be read and were not checked (unknown): %s', \count($unreadable), self::UNREADABLE),
            $unchecked === 0 ? '' : \sprintf('; %d storefront JavaScript files not checked for skimmer patterns (unknown): %s', $unchecked, self::JS_UNCHECKED)
        ), complete: $unreadable === []);
    }

    private static function hash(string $pathname): ?string
    {
        $sha = @hash_file('sha256', $pathname);

        return \is_string($sha) ? $sha : null;
    }

    /** @param array<string, string> $unreadable */
    private function checkCompiledJs(ScanRun $run, array &$unreadable): int
    {
        $sources = $this->baseline->extensionJsSourceHashes();
        if ($sources === []) {
            return 0;
        }

        $unknown = [];
        foreach ($this->scope->compiledPublicJs() as $path => $file) {
            $sha = is_readable($file->getPathname()) ? self::hash($file->getPathname()) : null;
            if ($sha === null) {
                $unreadable[(string) $path] = FileBaseline::pathHash((string) $path);
                continue;
            }
            if (!isset($sources[$sha])) {
                $unknown[(string) $path] = $sha;
            }
        }
        if ($unknown === []) {
            return 0;
        }

        $outcome = $this->scanner->scan(array_fill_keys(array_keys($unknown), true));
        $unchecked = 0;
        foreach ($unknown as $path => $sha) {
            $result = $outcome['results'][$path] ?? null;
            $signatures = $result === null ? null : array_values(array_filter($result['findings'], static fn (array $finding): bool => $finding['id'] === 'malware.signature'));
            if ($signatures === null) {
                ++$unchecked;
            }
            $critical = $signatures !== null && array_filter($signatures, static fn (array $finding): bool => $finding['severity'] === 'critical') !== [];

            $run->report(
                'js_unknown',
                $critical ? 'critical' : 'high',
                'Storefront JavaScript that no installed extension shipped (possible injected code)',
                'file',
                hash('sha256', $path),
                $path,
                ['sha256' => $result['sha256'] ?? $sha, 'signatures' => $signatures === null ? null : array_map(
                    static fn (array $finding): string => (string) ($finding['name'] ?? $finding['rule'] ?? $finding['id']),
                    $signatures
                ), 'excerpt' => $signatures[0]['excerpt'] ?? null]
            );
        }

        return $outcome['outcome'] === CloudClient::OK ? $unchecked : \count($unknown);
    }
}
