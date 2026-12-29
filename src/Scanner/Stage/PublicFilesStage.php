<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner\Stage;

use Doctrine\DBAL\Connection;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Scanner\CloudScanClient;
use Solu1Guard25\Scanner\ScanFindingTexts;
use Solu1Guard25\Scanner\ScanSettings;
use Solu1Guard25\Scanner\SelfCheckToken;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\StageResult;
use Shopware\Core\DevOps\Environment\EnvironmentHelper;
use Shopware\Core\Defaults;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class PublicFilesStage implements ScanStageInterface
{
    /**
     * @var list<array{path: string, signature: string, severity: string, title: string}>
     */
    private const URL_CHECKS = [
        ['path' => '/.env', 'signature' => '/^\s*(APP_SECRET|DATABASE_URL|APP_ENV)\s*=/m', 'severity' => 'critical', 'title' => 'The .env file (database password, app secret) can be downloaded'],
        ['path' => '/.env.local', 'signature' => '/^\s*(APP_SECRET|DATABASE_URL|APP_ENV)\s*=/m', 'severity' => 'critical', 'title' => 'The .env.local file (database password, app secret) can be downloaded'],
        ['path' => '/.git/config', 'signature' => '/\[core\]/', 'severity' => 'critical', 'title' => 'The Git repository (full source code and history) can be downloaded'],
        ['path' => '/composer.json', 'signature' => '/"require"\s*:/', 'severity' => 'high', 'title' => 'composer.json can be downloaded: the web server points to the project folder instead of public/'],
        ['path' => '/composer.lock', 'signature' => '/"packages"\s*:/', 'severity' => 'high', 'title' => 'composer.lock (exact versions of every package) can be downloaded'],
        ['path' => '/var/log/prod.log', 'signature' => '/\.(INFO|ERROR|CRITICAL|WARNING):/', 'severity' => 'high', 'title' => 'The application log can be downloaded'],
        ['path' => '/phpinfo.php', 'signature' => '/phpinfo\(\)|PHP Version/i', 'severity' => 'high', 'title' => 'A phpinfo page reveals the server configuration'],
        ['path' => '/info.php', 'signature' => '/phpinfo\(\)|PHP Version/i', 'severity' => 'high', 'title' => 'A phpinfo page reveals the server configuration'],
        ['path' => '/adminer.php', 'signature' => '/adminer/i', 'severity' => 'critical', 'title' => 'A database admin tool (Adminer) is publicly reachable'],
        ['path' => '/shopware-installer.phar.php', 'signature' => '/shopware|installer/i', 'severity' => 'high', 'title' => 'The Shopware web installer was left on the server'],
        ['path' => '/backup.sql', 'signature' => '/(CREATE TABLE|INSERT INTO)/i', 'severity' => 'critical', 'title' => 'A database dump can be downloaded'],
        ['path' => '/dump.sql', 'signature' => '/(CREATE TABLE|INSERT INTO)/i', 'severity' => 'critical', 'title' => 'A database dump can be downloaded'],
        ['path' => '/database.sql', 'signature' => '/(CREATE TABLE|INSERT INTO)/i', 'severity' => 'critical', 'title' => 'A database dump can be downloaded'],
    ];

    private const MAX_ENTRIES = 3000;
    private const DISK_UNCHECKED = 'Files in the web root not checked (unknown): ';
    private const SKIP_DIRECTORIES = ['media', 'thumbnail', 'theme', 'bundles', 'sitemap', 'fonts', 'static'];
    private const MAX_HOSTS = 3;

    public function __construct(
        private readonly Connection $connection,
        private readonly HttpClientInterface $httpClient,
        private readonly SelfCheckToken $selfCheckToken,
        private readonly ScanSettings $config,
        private readonly CloudScanClient $client,
        private readonly string $projectDir,
    ) {
    }

    public static function getName(): string
    {
        return 'public';
    }

    public function runsIn(string $mode): bool
    {
        return $mode === ScanService::MODE_FULL;
    }

    public function run(ScanRun $run): StageResult
    {
        $disk = $this->checkDisk($run);

        if (!$this->config->isPublicFilesCheckEnabled()) {
            return $disk ?? StageResult::done('Checked files on disk; URL checks are switched off');
        }

        $unreachable = [];
        foreach ($this->baseUrls() as $base) {
            foreach (self::URL_CHECKS as $check) {
                try {
                    $body = $this->fetch($base . $check['path']);
                } catch (ExceptionInterface $exception) {
                    $unreachable[$base] = $exception->getMessage();
                    break;
                }

                if ($body !== null && preg_match($check['signature'], $body) === 1) {
                    $run->report('public_file_exposed', $check['severity'], $check['title'], 'url', hash('sha256', $base . $check['path']), $base . $check['path']);
                }
            }
        }

        if ($disk !== null) {
            return $disk;
        }
        if ($unreachable !== []) {
            return StageResult::done('Could not reach: ' . implode(', ', array_keys($unreachable)), complete: false);
        }

        return StageResult::done();
    }

    private function checkDisk(ScanRun $run): ?StageResult
    {
        $public = $this->projectDir . '/public';
        if (!is_dir($public)) {
            return null;
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($public, \FilesystemIterator::SKIP_DOTS),
                static fn (\SplFileInfo $file, string $key, \RecursiveDirectoryIterator $it): bool => !($file->isDir() && $it->getSubPath() === '' && \in_array($file->getFilename(), self::SKIP_DIRECTORIES, true))
            ),
            \RecursiveIteratorIterator::SELF_FIRST,
            \RecursiveIteratorIterator::CATCH_GET_CHILD
        );
        $iterator->setMaxDepth(2);

        $entries = [];
        $truncated = false;
        /** @var \SplFileInfo $file */
        foreach ($iterator as $file) {
            if ($file->isLink() || (!$file->isFile() && !$file->isDir())) {
                continue;
            }
            $path = 'public/' . str_replace('\\', '/', substr($file->getPathname(), \strlen($public) + 1));
            if (\strlen($path) > 1024) {
                continue;
            }
            if (\count($entries) >= self::MAX_ENTRIES) {
                $truncated = true;
                break;
            }
            $entries[$path] = ['path' => $path, 'type' => $file->isDir() ? 'dir' : 'file'];
        }
        if ($entries === []) {
            return null;
        }

        $response = $this->client->site(['publicEntries' => array_values($entries)]);
        if ($response['outcome'] === CloudClient::NOT_IN_PLAN) {
            return StageResult::done(self::DISK_UNCHECKED . 'part of the security scan, not in your plan', complete: false);
        }
        if ($response['outcome'] !== CloudClient::OK) {
            return CloudScanClient::unavailable($response['outcome'], self::DISK_UNCHECKED);
        }
        foreach ($response['findings'] as $finding) {
            $path = str_starts_with($finding['key'], 'public:') ? substr($finding['key'], 7) : null;
            if (!str_starts_with($finding['id'], 'public_files.') || $path === null || !isset($entries[$path])) {
                continue;
            }
            $run->report(ScanFindingTexts::type($finding['id']), $finding['severity'], ScanFindingTexts::siteTitle($finding), 'file', hash('sha256', $path), $path);
        }

        return $truncated ? StageResult::done(\sprintf('More than %d entries in the web root; only the first %d were checked', self::MAX_ENTRIES, self::MAX_ENTRIES), complete: false) : null;
    }

    /**
     * Returns the first 64 KB of a 200 response, or null for any other status. Redirects are not followed.
     */
    private function fetch(string $url): ?string
    {
        $response = $this->httpClient->request('GET', $url, [
            'headers' => [SelfCheckToken::HEADER => $this->selfCheckToken->create((string) parse_url($url, \PHP_URL_PATH)), 'User-Agent' => 'guard25 self-check'],
            'max_redirects' => 0,
            'timeout' => 5,
            'max_duration' => 10,
        ]);

        if ($response->getStatusCode() !== 200) {
            $response->cancel();

            return null;
        }

        $body = '';
        foreach ($this->httpClient->stream($response) as $chunk) {
            $body .= $chunk->getContent();
            if (\strlen($body) > 65536) {
                $response->cancel();
                break;
            }
        }

        return $body;
    }

    /** @return list<string> */
    private function baseUrls(): array
    {
        $urls = $this->connection->fetchFirstColumn(
            'SELECT `domain`.`url` FROM `sales_channel_domain` `domain`
             INNER JOIN `sales_channel` `channel` ON `channel`.`id` = `domain`.`sales_channel_id`
             WHERE `channel`.`active` = 1 AND `channel`.`type_id` = :storefront',
            ['storefront' => hex2bin(Defaults::SALES_CHANNEL_TYPE_STOREFRONT)]
        );
        $urls[] = (string) EnvironmentHelper::getVariable('APP_URL', '');

        $bases = [];
        foreach ($urls as $url) {
            $parts = parse_url((string) $url);
            if (!isset($parts['scheme'], $parts['host'])) {
                continue;
            }
            $bases[$parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '')] = true;
        }

        return \array_slice(array_keys($bases), 0, self::MAX_HOSTS);
    }
}
