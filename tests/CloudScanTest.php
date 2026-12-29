<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\License\BackendClient;
use Solu1Guard25\License\LicenseService;
use Solu1Guard25\Monitoring\SecurityState;
use Solu1Guard25\Scanner\CloudFileScanner;
use Solu1Guard25\Scanner\CloudScanClient;
use Solu1Guard25\Scanner\ContentTags;
use Solu1Guard25\Scanner\FileBaseline;
use Solu1Guard25\Scanner\FileScope;
use Solu1Guard25\Scanner\IssueStore;
use Solu1Guard25\Scanner\PackageInventory;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\ScanSettings;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\SelfCheckToken;
use Solu1Guard25\Scanner\Stage\ContentSafetyStage;
use Solu1Guard25\Scanner\Stage\FileChangesStage;
use Solu1Guard25\Scanner\Stage\MalwareStage;
use Solu1Guard25\Scanner\Stage\PublicFilesStage;
use Solu1Guard25\Scanner\Stage\ServerStateStage;
use Solu1Guard25\Scanner\StageResult;
use Symfony\Component\HttpClient\MockHttpClient;

$root = sys_get_temp_dir() . '/s25-cloud-scan-' . bin2hex(random_bytes(4));
$write = static function (string $path, string $content) use ($root): void {
    @mkdir(dirname($root . '/' . $path), 0o777, true);
    file_put_contents($root . '/' . $path, $content);
};
$remove = static function (string $directory) use (&$remove): void {
    foreach (is_dir($directory) ? (array) scandir($directory) : [] as $name) {
        if ($name === '.' || $name === '..') {
            continue;
        }
        is_dir($directory . '/' . $name) && !is_link($directory . '/' . $name) ? $remove($directory . '/' . $name) : unlink($directory . '/' . $name);
    }
    @rmdir($directory);
};

$t = new KernelTestHelper();
try {
    $t->run(static function (KernelTestHelper $t) use ($root, $write): void {
        $e = KernelTestHelper::expect(...);
        $db = $t->db;
        $container = $t->kernel->getContainer();
        $cloud = new CloudClient($container->get(BackendClient::class), $container->get(LicenseService::class));
        $client = new CloudScanClient($cloud);
        $issues = new IssueStore($db);
        $calls = static fn (string $path): array => array_values(array_filter($t->backendRequests, static fn (array $request): bool => $request['path'] === $path));
        $runStage = static function (ScanStageInterface $stage, string $mode) use ($issues): array {
            $scanId = Uuid::randomHex();
            $cursor = [];
            $steps = 0;
            do {
                $result = $stage->run(new ScanRun($scanId, $mode, $cursor, $stage::getName(), $issues));
                $cursor = $result->cursor ?? [];
            } while (!$result->done && ++$steps < 20);

            return [$result, $scanId];
        };
        $issue = static fn (string $type, string $label): array|false => $db->fetchAssociative(
            'SELECT `stage`, `type`, `severity`, `title`, `subject_type`, `subject_id`, `subject_label`, `details`, `status` FROM `s25_guard25_scan_issue`
             WHERE `type` = :type AND `subject_label` = :label',
            ['type' => $type, 'label' => $label]
        );

        $ref = str_repeat('a1', 20);
        $installed = ['packages' => [
            ['name' => 'acme/lib', 'version' => 'v1.2.3', 'dist' => ['type' => 'zip', 'url' => 'https://api.github.com/repos/Acme/lib/zipball/' . $ref, 'reference' => $ref], 'install-path' => '../acme/lib'],
            ['name' => 'acme/local', 'version' => 'dev-main', 'dist' => ['type' => 'path', 'url' => '../local'], 'install-path' => '../acme/local'],
            ['name' => 'acme/gitlab', 'version' => '1.0.0', 'dist' => ['type' => 'zip', 'url' => 'https://gitlab.com/acme/gitlab.zip', 'reference' => $ref]],
            ['name' => 'acme/escape', 'version' => '1.0.0', 'dist' => ['type' => 'zip', 'url' => 'https://codeload.github.com/acme/escape/legacy.zip/' . $ref, 'reference' => $ref], 'install-path' => '../../../../etc'],
            ['name' => 'acme/codeload', 'version' => '2.0.0', 'dist' => ['type' => 'zip', 'url' => 'https://codeload.github.com/acme/codeload/legacy.zip/' . $ref, 'reference' => strtoupper($ref)]],
            ['name' => 'Bad Name/x', 'version' => '1.0.0', 'dist' => ['type' => 'zip', 'url' => 'https://api.github.com/repos/a/b/zipball/' . $ref, 'reference' => $ref]],
            ['name' => 'acme/shortref', 'version' => '1.0.0', 'dist' => ['type' => 'zip', 'url' => 'https://api.github.com/repos/a/b/zipball/abc', 'reference' => 'abc']],
        ]];
        $write('vendor/composer/installed.json', (string) json_encode($installed));
        $write('vendor/acme/lib/src/Official.php', "<?php\necho 1;\n");
        $write('vendor/acme/lib/src/Modified.php', "<?php\necho 'changed';\n");
        $write('vendor/other/thing/Thing.php', "<?php\necho 3;\n");
        $write('public/shell.php', "<?php\necho 'probe';\n");
        $write('public/index.php', "<?php\necho 'front';\n");
        $write('custom/plugins/Demo/src/Resources/app/storefront/dist/storefront/js/demo/demo.js', 'console.log("demo");');
        $write('public/theme/abc/js/demo/demo.js', 'console.log("demo");');
        $write('public/theme/abc/js/injected.js', 'var skim = 1;');
        $write('public/backup.sql', 'CREATE TABLE x (id INT);');
        $write('public/.DS_Store', 'x');
        $write('public/downloads/old.zip', 'x');
        $write('public/media/skip.sql', 'x');

        $inventory = new PackageInventory($root);
        $packages = $inventory->packages();
        $e(array_keys($packages) === ['vendor/acme/lib', 'vendor/acme/codeload'], 'Package selection wrong: ' . json_encode(array_keys($packages)));
        $e($packages['vendor/acme/lib'] === ['name' => 'acme/lib', 'version' => '1.2.3', 'path' => 'vendor/acme/lib', 'source' => ['owner' => 'Acme', 'repo' => 'lib', 'reference' => $ref]],
            'Package facts wrong: ' . json_encode($packages['vendor/acme/lib']));
        $e($packages['vendor/acme/codeload']['source'] === ['owner' => 'acme', 'repo' => 'codeload', 'reference' => $ref], 'Codeload package not parsed');
        $e($inventory->packagePathOf('vendor/acme/lib/src/Official.php') === 'vendor/acme/lib' && $inventory->packagePathOf('vendor/other/thing/Thing.php') === null
            && $inventory->packagePathOf('vendor/acme/libx/a.php') === null, 'Package lookup wrong');
        $e(array_keys(PackageInventory::parse((string) json_encode([$installed['packages'][0]]))) === ['vendor/acme/lib'], 'Composer 1 format not read');
        $e(PackageInventory::parse('nonsense') === [] && (new PackageInventory($root . '/missing'))->packages() === [], 'Missing inventory not empty');

        $tags = ContentTags::extract('<p>x</p><script src="https://a.top/x.js"></script><img src=x onerror="alert(1)"><iframe width="0" height="0" src="https://b.top"></iframe>'
            . '<meta http-equiv="refresh" content="0;url=https://c.top"><a href="javascript:alert(1)">x</a><div class="button">plain</div>');
        $e(count($tags) === 5 && str_starts_with($tags[0], '<script') && str_contains($tags[1], 'onerror') && str_starts_with($tags[2], '<iframe')
            && str_starts_with($tags[3], '<meta') && str_contains($tags[4], 'javascript:'), 'Content tags wrong: ' . json_encode($tags));
        $json = ContentTags::extract((string) json_encode(['content' => ['value' => '<script>eval(atob("eA=="))</script>'], 'url' => 'javascript:void(0)']));
        $e(($json[0] ?? null) === '<script>eval(atob("eA=="))</script>' && str_contains($json[1] ?? '', 'javascript:void(0)'), 'JSON content not decoded: ' . json_encode($json));
        $many = ContentTags::extract(str_repeat('<script>a()</script>', 30), '<script>' . str_repeat('x', 9000) . '</script>');
        $e(count(ContentTags::extract(implode('', array_map(static fn (int $i): string => "<script>f$i()</script>", range(1, 30))))) === ContentTags::MAX_TAGS
            && count($many) === 2 && mb_strlen($many[1]) === ContentTags::MAX_LENGTH && ContentTags::extract('plain eval( text') === [], 'Tag limits wrong');

        $db->executeStatement('DELETE FROM `s25_guard25_file_baseline`');
        $db->executeStatement('DELETE FROM `s25_guard25_scan_issue`');
        $scope = new FileScope($root);
        $baseline = new FileBaseline($db, $scope);
        $scanner = new CloudFileScanner($client, $inventory, $scope);
        $filesStage = new FileChangesStage($scope, $baseline, new SecurityState($db), $scanner);
        $malwareStage = new MalwareStage($baseline, $scanner, $issues);

        $verified = ['vendor/acme/lib/src/Official.php' => true];
        $t->backend = static function (string $path, array $body) use (&$verified): ?array {
            if ($path !== CloudScanClient::FILES_PATH) {
                return null;
            }
            $files = [];
            foreach ($body['files'] as $file) {
                $findings = [];
                $need = false;
                if (isset($verified[$file['path']])) {
                    $files[] = ['path' => $file['path'], 'verified' => true, 'needContent' => false, 'findings' => []];
                    continue;
                }
                if ($file['path'] === 'vendor/acme/lib/src/Modified.php') {
                    $findings[] = ['check' => 'malware', 'id' => 'package.modified', 'severity' => 'critical', 'package' => 'acme/lib'];
                }
                if ($file['path'] === 'public/shell.php') {
                    $findings[] = ['check' => 'malware', 'id' => 'malware.forbidden_location', 'severity' => 'critical'];
                    $findings[] = ['check' => 'malware', 'id' => 'bogus', 'severity' => 'critical'];
                    $findings[] = ['check' => 'malware', 'id' => 'malware.double_extension', 'severity' => 'urgent'];
                }
                if (in_array($file['path'], ['public/shell.php', 'public/theme/abc/js/injected.js'], true)) {
                    if (isset($file['content'])) {
                        $findings[] = ['check' => 'malware', 'id' => 'malware.signature', 'severity' => 'critical', 'rule' => $file['unknownJs'] ? 'js_skimmer' : 'php_eval_input',
                            'name' => $file['unknownJs'] ? 'Card skimmer' : 'Executes code sent in the request', 'excerpt' => "line\none"];
                    } else {
                        $need = true;
                    }
                }
                $files[] = ['path' => $file['path'], 'verified' => false, 'needContent' => $need, 'findings' => $findings];
            }
            $files[] = ['path' => 'not/requested.php', 'verified' => true, 'needContent' => false, 'findings' => []];

            return [200, ['rulesVersion' => '2026.12.17', 'coverage' => [['code' => 'package_checksums_unavailable', 'package' => 'acme/lib']], 'files' => $files]];
        };

        $t->backendRequests = [];
        [$result] = $runStage($filesStage, ScanService::MODE_FULL);
        $e($result->outcome === 'done' && str_contains((string) $result->note, 'snapshot created') && !str_contains((string) $result->note, 'not checked'), 'File snapshot wrong: ' . $result->note);
        $jsCalls = $calls(CloudScanClient::FILES_PATH);
        $e(count($jsCalls) === 2 && array_column($jsCalls[0]['body']['files'], 'path') === ['public/theme/abc/js/injected.js'] && $jsCalls[0]['body']['files'][0]['unknownJs'] === true
            && !isset($jsCalls[0]['body']['files'][0]['content']) && base64_decode($jsCalls[1]['body']['files'][0]['content']) === 'var skim = 1;', 'Unknown JS not sent: ' . json_encode($jsCalls));
        $js = $issue('js_unknown', 'public/theme/abc/js/injected.js');
        $e($js !== false && $js['severity'] === 'critical' && json_decode($js['details'], true)['signatures'] === ['Card skimmer'], 'Unknown JS signature not reported: ' . json_encode($js));
        $e($issue('js_unknown', 'public/theme/abc/js/demo/demo.js') === false, 'Shipped extension JS reported');
        $e($issue('php_in_forbidden_location', 'public/shell.php') === false, 'File stage still matched PHP locally');

        $t->backendRequests = [];
        [$result] = $runStage($malwareStage, ScanService::MODE_FULL);
        $requests = $calls(CloudScanClient::FILES_PATH);
        $first = $requests[0]['body'] ?? [];
        $sent = array_column(array_merge(...array_map(static fn (array $request): array => $request['body']['files'], $requests)), null, 'path');
        $official = $sent['vendor/acme/lib/src/Official.php'] ?? [];
        $e($result->outcome === 'done' && $result->complete && str_contains((string) $result->note, 'official checksums unavailable for acme/lib'), 'Malware stage result wrong: ' . $result->note);
        $e(($official['md5'] ?? null) === md5("<?php\necho 1;\n") && ($official['sha256'] ?? null) === hash('sha256', "<?php\necho 1;\n") && ($official['size'] ?? null) === 14
            && ($official['unknownJs'] ?? null) === false && !isset($official['content']), 'File facts wrong: ' . json_encode($official));
        $e(array_filter($first['files'], static fn (array $file): bool => isset($file['content'])) === [] && $first['packages'] === [[
            'name' => 'acme/lib', 'version' => '1.2.3', 'path' => 'vendor/acme/lib', 'source' => ['owner' => 'Acme', 'repo' => 'lib', 'reference' => $ref]]], 'First request wrong: ' . json_encode($first['packages']));
        $contentRequest = array_values(array_filter($requests, static fn (array $request): bool => isset($request['body']['files'][0]['content'])))[0]['body'] ?? [];
        $e(array_column($contentRequest['files'] ?? [], 'path') === ['public/shell.php'] && base64_decode($contentRequest['files'][0]['content']) === "<?php\necho 'probe';\n", 'Content not sent on request');
        $e(!str_contains((string) json_encode(array_column($requests, 'body')), $root), 'Absolute paths sent');
        $forbidden = $issue('php_in_forbidden_location', 'public/shell.php');
        $signature = $issue('malware_signature', 'public/shell.php');
        $modified = $issue('package_modified', 'vendor/acme/lib/src/Modified.php');
        $e($forbidden !== false && $forbidden['stage'] === 'malware' && $forbidden['severity'] === 'critical' && $forbidden['subject_id'] === FileBaseline::pathHash('public/shell.php'), 'Forbidden location not reported');
        $e($signature !== false && $signature['title'] === 'Executes code sent in the request' && json_decode($signature['details'], true)['signature'] === 'php_eval_input'
            && json_decode($signature['details'], true)['excerpt'] === 'line one', 'Signature not reported: ' . json_encode($signature));
        $e($modified !== false && $modified['title'] === 'File differs from the official release of acme/lib' && json_decode($modified['details'], true)['package'] === 'acme/lib', 'Package change not reported');
        $e((int) $db->fetchOne('SELECT COUNT(*) FROM `s25_guard25_scan_issue` WHERE `type` IN (:types)', ['types' => ['bogus', 'double_extension']], ['types' => \Doctrine\DBAL\ArrayParameterType::STRING]) === 0, 'Invalid server finding stored');
        $e((int) $db->fetchOne('SELECT COUNT(*) FROM `s25_guard25_file_baseline` WHERE `content_checked_sha256` IS NULL OR `content_checked_sha256` <> `current_sha256`') === 0, 'Checked files not marked');

        $write('vendor/acme/lib/src/Official.php', "<?php\necho 'release 2';\n");
        $write('vendor/acme/lib/src/Modified.php', "<?php\necho 'changed again';\n");
        $runStage($filesStage, ScanService::MODE_QUICK);
        $e(($issue('file_changed', 'vendor/acme/lib/src/Official.php')['status'] ?? null) === 'open', 'Changed vendor file not reported by the file stage');
        $t->backendRequests = [];
        [$result] = $runStage($malwareStage, ScanService::MODE_QUICK);
        $quickPaths = array_column(array_merge(...array_map(static fn (array $request): array => $request['body']['files'], $calls(CloudScanClient::FILES_PATH))), 'path');
        sort($quickPaths);
        $e($quickPaths === ['vendor/acme/lib/src/Modified.php', 'vendor/acme/lib/src/Official.php'], 'Quick scan sent unchanged files: ' . json_encode($quickPaths));
        $e(($issue('file_changed', 'vendor/acme/lib/src/Official.php')['status'] ?? null) === 'resolved' && ($issue('file_changed', 'vendor/acme/lib/src/Modified.php')['status'] ?? null) === 'open',
            'Verified file not accepted or unverified file accepted');
        $row = $db->fetchAssociative('SELECT `accepted_sha256`, `current_sha256` FROM `s25_guard25_file_baseline` WHERE `path_hash` = :h', ['h' => FileBaseline::pathHash('vendor/acme/lib/src/Official.php')]);
        $e($row !== false && $row['accepted_sha256'] === $row['current_sha256'] && $row['current_sha256'] === hash('sha256', "<?php\necho 'release 2';\n") && str_contains((string) $result->note, '1 changed files match'), 'Baseline not accepted: ' . $result->note);
        $runStage($filesStage, ScanService::MODE_QUICK);
        $e(($issue('file_changed', 'vendor/acme/lib/src/Official.php')['status'] ?? null) === 'resolved', 'Accepted official file reported again');

        [$before] = $runStage($filesStage, ScanService::MODE_QUICK);
        $watched = static fn (StageResult $result): int => (int) $result->note;
        $locked = $root . '/vendor/other/thing/Thing.php';
        chmod($locked, 0o000);
        clearstatcache();
        $readableAnyway = is_readable($locked);
        if ($readableAnyway) {
            echo "SKIP unreadable file check: this user can read files without permission\n";
        } else {
            [$result] = $runStage($filesStage, ScanService::MODE_QUICK);
            $gap = $issue('file_unreadable', 'vendor/other/thing/Thing.php');
            $e($result->outcome === 'done' && !$result->complete && str_contains((string) $result->note, '1 files could not be read'), 'Unreadable file not reported as incomplete: ' . $result->note);
            $e($watched($result) === $watched($before) - 1, 'Unreadable file counted as watched: ' . $before->note . ' / ' . $result->note);
            $e($gap !== false && $gap['status'] === 'open' && $gap['stage'] === 'files' && $gap['subject_id'] === FileBaseline::pathHash('vendor/other/thing/Thing.php'), 'Unreadable file finding missing: ' . json_encode($gap));
            $e($issue('file_deleted', 'vendor/other/thing/Thing.php') === false, 'Unreadable file reported as deleted');
            [$result] = $runStage($filesStage, ScanService::MODE_FULL);
            $e(!$result->complete && str_contains((string) $result->note, '1 files could not be read'), 'Full scan passed with an unreadable file: ' . $result->note);
        }
        chmod($locked, 0o644);
        clearstatcache();
        [$result, $scanId] = $runStage($filesStage, ScanService::MODE_QUICK);
        $issues->resolveNotReported($scanId, $result->complete ? ['files'] : [], []);
        $e($result->complete && !str_contains((string) $result->note, 'could not be read') && $watched($result) === $watched($before), 'Readable file not rechecked: ' . $result->note);
        $e($readableAnyway || ($issue('file_unreadable', 'vendor/other/thing/Thing.php')['status'] ?? null) === 'resolved', 'Complete rescan did not clear the unreadable file');

        $write('public/shell.php', "<?php\necho 'probe 2';\n");
        $runStage($filesStage, ScanService::MODE_QUICK);
        $unchecked = static fn (): int => (int) $db->fetchOne('SELECT COUNT(*) FROM `s25_guard25_file_baseline` WHERE `path_hash` = :h AND `content_checked_sha256` <> `current_sha256`', ['h' => FileBaseline::pathHash('public/shell.php')]);
        foreach ([
            'unreachable' => [[503, ['error' => ['code' => 'unavailable', 'message' => 'x']]], 'failed', MalwareStage::UNREACHABLE],
            'rate limited' => [[429, ['error' => ['code' => 'rate_limited', 'message' => 'x']]], 'failed', MalwareStage::UNREACHABLE],
            'not in plan' => [[403, ['error' => ['code' => 'feature_not_in_plan', 'message' => 'x']]], 'skipped', ScanService::NOT_IN_PLAN],
        ] as $label => [$reply, $outcome, $note]) {
            $t->backend = static fn (string $path): ?array => $path === CloudScanClient::FILES_PATH ? $reply : null;
            [$result] = $runStage($malwareStage, ScanService::MODE_QUICK);
            $e($result->outcome === $outcome && $result->note === $note && $unchecked() === 1, 'Failure not reported as unknown (' . $label . '): ' . $result->outcome . ' ' . $result->note);
        }
        $t->license(null);
        $t->backendRequests = [];
        [$result] = $runStage($malwareStage, ScanService::MODE_QUICK);
        $e($result->outcome === 'failed' && $result->note === MalwareStage::UNLICENSED && $calls(CloudScanClient::FILES_PATH) === [] && $unchecked() === 1, 'Unlicensed scan passed');
        $t->license();
        $t->backend = static fn (string $path): ?array => $path === CloudScanClient::FILES_PATH ? [503, []] : null;
        [$result] = $runStage($filesStage, ScanService::MODE_QUICK);
        $js = $issue('js_unknown', 'public/theme/abc/js/injected.js');
        $e(str_contains((string) $result->note, '1 storefront JavaScript files not checked') && $js['severity'] === 'high' && json_decode($js['details'], true)['signatures'] === null,
            'Unchecked JS reported as checked: ' . $result->note);

        $server = new ServerStateStage($db, $client, $root);
        $siteBody = null;
        $t->backend = static function (string $path, array $body) use (&$siteBody): ?array {
            if ($path !== CloudScanClient::SITE_PATH) {
                return null;
            }
            $siteBody = $body;

            return [200, ['findings' => [
                ['check' => 'server', 'key' => 'php', 'id' => 'server.php_end_of_life', 'severity' => 'high', 'item' => 'PHP 8.1.2', 'itemType' => 'server', 'params' => ['version' => '8.1', 'until' => '2025-12-31']],
                ['check' => 'server', 'key' => 'trusted_proxies', 'id' => 'server.proxy_not_trusted', 'severity' => 'high', 'item' => 'TRUSTED_PROXIES', 'itemType' => 'server', 'params' => []],
                ['check' => 'server', 'key' => 'disk', 'id' => 'server.disk_space_low', 'severity' => 'high', 'item' => 'disk', 'itemType' => 'server', 'params' => ['freeGb' => '0.5']],
                ['check' => 'server', 'key' => 'scheduled_tasks', 'id' => 'server.scheduled_tasks_not_running', 'severity' => 'high', 'item' => 'x', 'itemType' => 'server', 'params' => ['tasks' => 'solution25_guard25.cleanup']],
                ['check' => 'server', 'key' => 'new_thing', 'id' => 'server.new_thing', 'severity' => 'low', 'item' => 'Thing', 'itemType' => 'server', 'params' => ['a' => 'b', 'bad key' => 'c', 'n' => 5]],
                ['check' => 'content', 'key' => 'product:x', 'id' => 'content.redirect', 'severity' => 'high', 'item' => 'x', 'itemType' => 'product', 'params' => []],
                ['check' => 'server', 'key' => 'php', 'id' => 'server.php_end_of_life', 'severity' => 'fatal', 'item' => 'x', 'params' => []],
            ]]];
        };
        [$result] = $runStage($server, ScanService::MODE_FULL);
        $e($result->outcome === 'done' && is_array($siteBody) && $siteBody['php'] === PHP_VERSION && !array_key_exists('today', $siteBody)
            && array_keys($siteBody['proxy']) === ['trustedProxiesSet', 'recentClientIps', 'recentPrivateIps'] && is_array($siteBody['overdueTasks'])
            && is_int($siteBody['disk']['free'] ?? null) && !array_key_exists('content', $siteBody) && !str_contains((string) json_encode($siteBody), $root), 'Server facts wrong: ' . json_encode($siteBody));
        $php = $db->fetchAssociative("SELECT * FROM `s25_guard25_scan_issue` WHERE `type` = 'php_end_of_life' AND `stage` = 'server'");
        $e($php !== false && $php['title'] === 'PHP 8.1 no longer receives security fixes (since 2025-12-31)' && $php['subject_id'] === 'php' && $php['subject_label'] === 'PHP ' . PHP_VERSION && $php['severity'] === 'high',
            'PHP finding wrong: ' . json_encode($php));
        $e(($issue('disk_space_low', $root)['title'] ?? null) === 'Only 0.5 GB disk space left', 'Disk finding wrong');
        $e(is_array(json_decode((string) ($issue('proxy_not_trusted', 'TRUSTED_PROXIES')['details'] ?? 'null'), true)['seenIps'] ?? null), 'Local proxy params not added');
        $e(($issue('scheduled_tasks_not_running', 'solution25_guard25.cleanup')['severity'] ?? null) === 'high', 'Scheduled task finding wrong');
        $e(($issue('server_new_thing', 'Thing')['title'] ?? null) === 'Security finding from the guard25 service (server.new_thing)'
            && json_decode((string) $issue('server_new_thing', 'Thing')['details'], true) === ['a' => 'b'], 'Unknown server finding wrong');
        $e($issue('content_redirect', 'x') === false, 'Finding of another check stored by the server stage');
        $t->backend = static fn (string $path): ?array => $path === CloudScanClient::SITE_PATH ? [503, []] : null;
        [$result] = $runStage($server, ScanService::MODE_FULL);
        $e($result->outcome === 'failed' && str_starts_with((string) $result->note, ServerStateStage::UNCHECKED), 'Unreachable server check passed: ' . $result->outcome);
        $t->backend = static fn (string $path): ?array => $path === CloudScanClient::SITE_PATH ? [200, ['nothing' => true]] : null;
        [$result] = $runStage($server, ScanService::MODE_FULL);
        $e($result->outcome === 'failed', 'Malformed server answer passed');

        $t->set('publicFilesCheck', false);
        $public = new PublicFilesStage($db, new MockHttpClient(), $container->get(SelfCheckToken::class), new ScanSettings($t->config), $client, $root);
        $siteBody = null;
        $t->backend = static function (string $path, array $body) use (&$siteBody): ?array {
            if ($path !== CloudScanClient::SITE_PATH) {
                return null;
            }
            $siteBody = $body;

            return [200, ['findings' => [
                ['check' => 'public_files', 'key' => 'public:public/backup.sql', 'id' => 'public_files.risky_file', 'severity' => 'high', 'item' => 'public/backup.sql', 'itemType' => 'file', 'params' => []],
                ['check' => 'public_files', 'key' => 'public:public/.DS_Store', 'id' => 'public_files.ds_store', 'severity' => 'low', 'item' => 'public/.DS_Store', 'itemType' => 'file', 'params' => []],
                ['check' => 'public_files', 'key' => 'public:public/never-sent.sql', 'id' => 'public_files.risky_file', 'severity' => 'high', 'item' => 'x', 'itemType' => 'file', 'params' => []],
            ]]];
        };
        [$result] = $runStage($public, ScanService::MODE_FULL);
        $entries = array_column($siteBody['publicEntries'] ?? [], 'type', 'path');
        $e(array_keys($siteBody ?? []) === ['publicEntries'] && ($entries['public/backup.sql'] ?? null) === 'file' && ($entries['public/downloads'] ?? null) === 'dir'
            && ($entries['public/downloads/old.zip'] ?? null) === 'file' && !isset($entries['public/media/skip.sql']) && !isset($entries['public/theme/abc/js/injected.js']), 'Public entries wrong: ' . json_encode($entries));
        $e($result->outcome === 'done' && ($issue('risky_file_in_public', 'public/backup.sql')['severity'] ?? null) === 'high'
            && ($issue('risky_file_in_public', 'public/.DS_Store')['title'] ?? null) === 'macOS folder index in the web root (reveals file names)'
            && $issue('risky_file_in_public', 'public/never-sent.sql') === false, 'Public file findings wrong');
        $t->backend = static fn (string $path): ?array => $path === CloudScanClient::SITE_PATH ? [403, ['error' => ['code' => 'feature_not_in_plan', 'message' => 'x']]] : null;
        [$result] = $runStage($public, ScanService::MODE_FULL);
        $e($result->outcome === 'done' && $result->complete === false && str_contains((string) $result->note, 'not checked (unknown)'), 'Disk check without the plan passed');

        $snippetId = Uuid::randomHex();
        $setId = $db->fetchOne('SELECT `id` FROM `snippet_set` LIMIT 1');
        $db->insert('snippet', ['id' => Uuid::fromHexToBytes($snippetId), 'translation_key' => 's25test.cloud.script', 'snippet_set_id' => $setId, 'author' => 's25-test',
            'value' => '<p>Hi</p><script src="https://evil.example.top/a.js"></script><img src=x onerror="alert(1)">', 'created_at' => gmdate('Y-m-d H:i:s')]);
        $db->insert('system_config', ['id' => Uuid::randomBytes(), 'configuration_key' => 'S25Test.config.tracking', 'sales_channel_id' => null,
            'configuration_value' => (string) json_encode(['_value' => '<script src="https://cdn.example.top/t.js"></script>']), 'created_at' => gmdate('Y-m-d H:i:s')]);
        $db->insert('system_config', ['id' => Uuid::randomBytes(), 'configuration_key' => 'Solu1Guard25.config.s25TestScript', 'sales_channel_id' => null,
            'configuration_value' => (string) json_encode(['_value' => '<script>own()</script>']), 'created_at' => gmdate('Y-m-d H:i:s')]);
        $content = new ContentSafetyStage($db, $client);
        $bodies = [];
        $t->backend = static function (string $path, array $body) use (&$bodies, $snippetId): ?array {
            if ($path !== CloudScanClient::SITE_PATH) {
                return null;
            }
            $bodies[] = $body;

            return [200, ['findings' => [
                ['check' => 'content', 'key' => 'snippet:' . $snippetId, 'id' => 'content.foreign_script', 'severity' => 'high', 'item' => 's25test.cloud.script', 'itemType' => 'snippet', 'params' => ['type' => 'snippet', 'id' => $snippetId]],
                ['check' => 'content', 'key' => 'setting:S25Test.config.tracking', 'id' => 'content.inline_script', 'severity' => 'low', 'item' => 'S25Test.config.tracking', 'itemType' => 'setting', 'params' => []],
                ['check' => 'content', 'key' => 'product:' . str_repeat('f', 32), 'id' => 'content.redirect', 'severity' => 'high', 'item' => 'x', 'itemType' => 'product', 'params' => []],
            ]]];
        };
        [$result] = $runStage($content, ScanService::MODE_FULL);
        $entriesByKey = [];
        foreach ($bodies as $body) {
            foreach ($body['content'] as $entry) {
                $entriesByKey[$entry['type'] . ':' . $entry['id']] = $entry;
            }
        }
        $snippetEntry = $entriesByKey['snippet:' . $snippetId] ?? null;
        $settingEntry = $entriesByKey['setting:S25Test.config.tracking'] ?? null;
        $expectedDomains = [];
        foreach ($db->fetchFirstColumn('SELECT `url` FROM `sales_channel_domain`') as $url) {
            $expectedDomains[strtolower((string) parse_url((string) $url, PHP_URL_HOST))] = true;
        }
        $e($result->outcome === 'done' && $snippetEntry !== null && $snippetEntry['label'] === 's25test.cloud.script'
            && $snippetEntry['tags'] === ['<script src="https://evil.example.top/a.js"></script>', '<img src=x onerror="alert(1)">'], 'Snippet entry wrong: ' . json_encode($snippetEntry));
        $e($settingEntry !== null && $settingEntry['tags'] === ['<script src="https://cdn.example.top/t.js"></script>'] && !isset($entriesByKey['setting:Solu1Guard25.config.s25TestScript']),
            'Setting entry wrong: ' . json_encode($settingEntry));
        $e(is_array($bodies[0]['domains'] ?? null) && $bodies[0]['domains'] !== [] && array_diff($bodies[0]['domains'], array_keys($expectedDomains)) === []
            && array_diff(array_keys($bodies[0]), ['domains', 'content']) === [], 'Domains wrong: ' . json_encode($bodies[0]['domains'] ?? null));
        $foreign = $issue('content_foreign_script', 's25test.cloud.script');
        $e($foreign !== false && $foreign['subject_type'] === 'snippet' && $foreign['subject_id'] === $snippetId && $foreign['severity'] === 'high'
            && $foreign['title'] === 'Script from an unknown external website in a text snippet'
            && json_decode($foreign['details'], true)['excerpt'] === '<script src="https://evil.example.top/a.js"></script>', 'Content finding wrong: ' . json_encode($foreign));
        $e(($issue('content_inline_script', 'S25Test.config.tracking')['subject_id'] ?? null) === 'S25Test.config.tracking', 'Setting finding wrong');
        $e((int) $db->fetchOne("SELECT COUNT(*) FROM `s25_guard25_scan_issue` WHERE `type` = 'content_redirect'") === 0, 'Finding for unsent content stored');
        $t->backend = static fn (string $path): ?array => $path === CloudScanClient::SITE_PATH ? [503, []] : null;
        [$result] = $runStage($content, ScanService::MODE_FULL);
        $e($result->outcome === 'failed' && str_starts_with((string) $result->note, 'Content areas not checked (unknown)'), 'Unreachable content check passed: ' . $result->outcome);
        $t->backend = null;
    }, 'Cloud scan checks passed (rolled back)');
} finally {
    $remove($root);
}
