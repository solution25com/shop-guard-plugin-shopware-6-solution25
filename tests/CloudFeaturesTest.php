<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Psr\Log\NullLogger;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Cloud\CloudStatus;
use Solu1Guard25\Cloud\DetectionRules;
use Solu1Guard25\Cloud\MonitorUrl;
use Solu1Guard25\Cloud\OffsiteLogForwarder;
use Solu1Guard25\Cloud\OffsiteLogPolicy;
use Solu1Guard25\Configuration\SensitiveSettingCipher;
use Solu1Guard25\Firewall\IpReputationStore;
use Solu1Guard25\License\BackendClient;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\License\LicenseRouteGuard;
use Solu1Guard25\License\LicenseService;
use Solu1Guard25\Monitoring\SecurityState;
use Solu1Guard25\Notification\AlertChannels;
use Solu1Guard25\Scanner\CloudScanClient;
use Solu1Guard25\Scanner\HardeningFacts;
use Solu1Guard25\Scanner\IssueStore;
use Solu1Guard25\Scanner\ScanFindingTexts;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\SelfCheckToken;
use Solu1Guard25\Scanner\Stage\ServerStateStage;
use Solu1Guard25\Scripts\ScriptCollector;
use Solu1Guard25\Scripts\ScriptExtractor;
use Solu1Guard25\Scripts\ScriptInventory;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\Event\TerminateEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    $container = $t->kernel->getContainer();
    $api = '/api/_action/s25-guard25/';
    $calls = static fn (string $path): array => array_values(array_filter($t->backendRequests, static fn (array $request): bool => $request['path'] === $path));
    $without = static fn (string ...$features): array => array_values(array_diff(Feature::ALL, $features));
    $entitlements = $container->get(Entitlements::class);
    $cloud = new CloudClient($container->get(BackendClient::class), $container->get(LicenseService::class));
    $state = new SecurityState($db);

    foreach (['domain_monitoring', 'blocklist_monitoring', 'alert_channels', 'script_monitoring', 'virtual_patching'] as $feature) {
        $e(in_array($feature, Feature::ALL, true), 'Feature missing: ' . $feature);
    }
    foreach (['alert_channels' => Feature::ALERT_CHANNELS, 'alert_channels_test' => Feature::ALERT_CHANNELS, 'scripts' => Feature::SCRIPT_MONITORING, 'scripts_approve' => Feature::SCRIPT_MONITORING] as $route => $feature) {
        $e(LicenseRouteGuard::featureOf('api.action.s25_guard25.' . $route) === $feature, 'Route not mapped: ' . $route);
    }

    foreach ([
        ['slack', 'https://hooks.slack.com/services/T0/B0/abc', true],
        ['slack', 'https://evil.example/services/T0', false],
        ['slack', 'http://hooks.slack.com/services/T0', false],
        ['teams', 'https://acme.webhook.office.com/webhookb2/x', true],
        ['webhook', 'https://hooks.example.com:443/guard25', true],
        ['webhook', 'https://hooks.example.com:8443/guard25', false],
        ['webhook', 'https://user:pass@hooks.example.com/x', false],
        ['webhook', 'https://hooks.example.com/' . str_repeat('a', 2100), false],
        ['webhook', 'https://hooks.example.com/a b', false],
    ] as [$type, $url, $valid]) {
        $e(AlertChannels::validUrl($type, $url) === $valid, 'Channel URL validation wrong: ' . $type . ' ' . substr($url, 0, 60));
    }
    $e(AlertChannels::validSecret(str_repeat('s', 16)) && !AlertChannels::validSecret(str_repeat('s', 15)) && !AlertChannels::validSecret(str_repeat('s', 10) . ' ' . str_repeat('s', 10))
        && !AlertChannels::validSecret(str_repeat('s', 129)), 'Webhook secret validation wrong');

    $slack = 'https://hooks.slack.com/services/T0ABC/B0DEF/' . bin2hex(random_bytes(12));
    $webhook = 'https://alerts.example.com/guard25/' . bin2hex(random_bytes(8));
    $secret = 'whsec-' . bin2hex(random_bytes(12));
    $t->set('twoFactorMode', 'disabled');
    $t->set('alertSlackUrl', $slack);
    $t->set('alertTeamsUrl', '');
    $t->set('alertWebhookUrl', $webhook);
    $t->set('alertWebhookSecret', $secret);
    $raw = (string) $db->fetchOne("SELECT configuration_value FROM system_config WHERE configuration_key = 'Solu1Guard25.config.alertSlackUrl' AND sales_channel_id IS NULL");
    $e(str_contains($raw, SensitiveSettingCipher::PREFIX) && !str_contains($raw, 'hooks.slack.com'), 'Channel URL stored in plain text: ' . $raw);
    $channels = $container->get(AlertChannels::class);
    $e($channels->payload() === [['type' => 'slack', 'url' => $slack], ['type' => 'webhook', 'url' => $webhook, 'secret' => $secret]], 'Channel payload wrong');
    $e($channels->summary() === [['type' => 'slack', 'host' => 'hooks.slack.com', 'signed' => false], ['type' => 'webhook', 'host' => 'alerts.example.com', 'signed' => true]], 'Channel summary wrong');
    $domain = $t->config->getDomain('Solu1Guard25.config');
    $e(!array_key_exists('Solu1Guard25.config.alertSlackUrl', $domain) && !array_key_exists('Solu1Guard25.config.alertWebhookSecret', $domain) && $domain !== [], 'Secret settings returned by getDomain');
    $audit = (string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'configuration.changed' AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.setting')) = 'Solu1Guard25.config.alertSlackUrl' ORDER BY id DESC LIMIT 1");
    $e(str_contains($audit, 'hooks.slack.com') && !str_contains($audit, 'B0DEF') && !str_contains($audit, 'enc:v1'), 'Channel change not masked in the audit: ' . $audit);
    $auditSecret = (string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'configuration.changed' AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.setting')) = 'Solu1Guard25.config.alertWebhookSecret' ORDER BY id DESC LIMIT 1");
    $e($auditSecret !== '' && !str_contains($auditSecret, $secret), 'Webhook secret in the audit');
    $thrown = false;
    try {
        $t->set('alertSlackUrl', 'https://evil.example/collect');
    } catch (\Throwable) {
        $thrown = true;
    }
    $e($thrown && $channels->payload()[0]['url'] === $slack, 'Foreign Slack host accepted');

    $admin = $t->createUser(true);
    [, $auth] = $t->login($admin['username'], $admin['password']);
    $token = (string) ($auth['access_token'] ?? '');
    $e($token !== '', 'Admin login failed');
    [$s, $body] = $t->request('/api/_action/system-config?domain=Solu1Guard25', token: $token, method: 'GET');
    $e($s === 200 && is_array($body) && !str_contains((string) json_encode($body), 'hooks.slack.com') && !str_contains((string) json_encode($body), $secret), 'Core system-config API returned channel secrets');
    [$s, $body] = $t->request($api . 'configuration', token: $token, method: 'GET');
    $fields = array_merge(...array_map(static fn (array $category): array => $category['fields'], $body['categories'] ?? []));
    $slackField = array_values(array_filter($fields, static fn (array $field): bool => $field['name'] === 'alertSlackUrl'))[0] ?? null;
    $e($s === 200 && $slackField !== null && $slackField['value'] === null && $slackField['hasValue'] === true && $slackField['sensitive'] === true
        && !str_contains((string) json_encode($body), $slack) && !str_contains((string) json_encode($body), $secret), 'Configuration API returned channel secrets');
    [$s, $body] = $t->request($api . 'alert-channels', token: $token, method: 'GET');
    $e($s === 200 && count($body['channels'] ?? []) === 2 && !str_contains((string) json_encode($body), $slack), 'Channel list wrong: ' . json_encode($body));

    $license = $container->get(LicenseService::class);
    $t->backendRequests = [];
    $license->checkIn();
    $checkIn = $calls('/v1/licenses/check-in')[0]['body'] ?? [];
    $e(($checkIn['alertChannels'] ?? null) === [['type' => 'slack', 'url' => $slack], ['type' => 'webhook', 'url' => $webhook, 'secret' => $secret]] && is_string($checkIn['monitorUrl'] ?? null),
        'Check-in channels wrong: ' . json_encode(array_keys($checkIn)));
    foreach ([Feature::DOMAIN_MONITORING, Feature::BLOCKLIST_MONITORING, Feature::SCRIPT_MONITORING] as $feature) {
        $t->license([Feature::ACTIVITY_LOG, $feature], 'pro');
        $entitlements->reset();
        $t->backendRequests = [];
        $license->checkIn();
        $e(is_string($calls('/v1/licenses/check-in')[0]['body']['monitorUrl'] ?? null), 'Monitor URL not sent with ' . $feature);
    }
    $t->license($without(Feature::ALERT_CHANNELS, Feature::UPTIME_MONITORING, Feature::DOMAIN_MONITORING, Feature::BLOCKLIST_MONITORING, Feature::SCRIPT_MONITORING), 'pro');
    $t->backendRequests = [];
    $license->checkIn();
    $checkIn = $calls('/v1/licenses/check-in')[0]['body'] ?? [];
    $e(!array_key_exists('alertChannels', $checkIn) && !array_key_exists('monitorUrl', $checkIn), 'Channels or monitor URL sent without the features');
    [$s, $body] = $t->request($api . 'alert-channels/test', [], $token);
    $e($s === 403 && ($body['error'] ?? null) === 'feature_not_in_plan', 'Channel test allowed without the feature: ' . $s);
    $t->license();

    $t->backend = static fn (string $path): ?array => $path === '/v1/alert-channels/test' ? [200, ['queued' => 2]] : null;
    $t->backendRequests = [];
    [$s, $body] = $t->request($api . 'alert-channels/test', [], $token);
    $paths = array_column($t->backendRequests, 'path');
    $e($s === 200 && ($body['queued'] ?? null) === 2 && array_search('/v1/licenses/check-in', $paths, true) < array_search('/v1/alert-channels/test', $paths, true),
        'Channel test wrong: ' . $s . ' ' . json_encode($paths));
    $e($t->auditCount('notification.channel_test') >= 1, 'Channel test not audited');
    $t->backend = static fn (string $path): ?array => $path === '/v1/alert-channels/test' ? [429, ['error' => ['code' => 'rate_limited', 'message' => 'x']]] : null;
    [$s, $body] = $t->request($api . 'alert-channels/test', [], $token);
    $e($s === 429 && ($body['error'] ?? null) === 'rate_limited', 'Channel test rate limit not passed on: ' . $s);
    $t->backend = null;
    foreach (AlertChannels::SETTINGS as $name) {
        $t->set($name, '');
    }
    [$s, $body] = $t->request($api . 'alert-channels/test', [], $token);
    $e($s === 400 && ($body['error'] ?? null) === 'no_channels', 'Channel test without channels accepted');

    $statusHandler = static fn (string $path): ?array => $path === '/v1/services/status' ? [200, [
        'domain' => ['host' => 'shop.example', 'certificate' => ['state' => 'expiring', 'validTo' => '2027-01-05T00:00:00Z', 'issuer' => 'Let\'s Encrypt', 'daysLeft' => 13, 'checkedAt' => '2026-12-23T00:00:00Z'],
            'dns' => ['state' => 'bogus'], 'registration' => ['state' => 'ok', 'expiresAt' => '2027-08-01T00:00:00Z', 'daysLeft' => 221]],
        'blocklists' => ['state' => 'listed', 'checkedAt' => '2026-12-23T01:00:00Z', 'lists' => [['id' => 'browser', 'state' => 'listed', 'since' => '2026-12-22T00:00:00Z'], ['id' => 'other', 'state' => 'clean']]],
        'scripts' => ['state' => 'alert', 'lastReportAt' => '2026-12-23T02:00:00Z', 'newItems' => 2, 'learningUntil' => null],
        'alertChannels' => ['channels' => [['type' => 'slack', 'host' => 'hooks.slack.com', 'state' => 'failing', 'lastDeliveredAt' => null, 'lastError' => 'http_404', 'url' => 'https://leak'], ['type' => 'pager', 'host' => 'x']]],
        'virtualPatches' => ['active' => 3, 'version' => 'vp-1'],
    ]] : null;
    $t->backend = $statusHandler;
    $cloudStatus = new CloudStatus($cloud, $entitlements, $container->get(DetectionRules::class), new OffsiteLogForwarder($cloud, $entitlements, $state, $db, new OffsiteLogPolicy($entitlements, $t->config)), new IpReputationStore($db), new ArrayAdapter());
    $status = $cloudStatus->get();
    $services = $status['services'];
    $e($services['domain']['certificate']['state'] === 'expiring' && $services['domain']['certificate']['daysLeft'] === 13 && $services['domain']['dns']['state'] === 'unknown'
        && $services['domain']['registration']['daysLeft'] === 221, 'Domain status wrong: ' . json_encode($services['domain']));
    $e($services['blocklists']['state'] === 'listed' && count($services['blocklists']['lists']) === 1, 'Blocklist status wrong');
    $e($services['scripts'] === ['state' => 'alert', 'lastReportAt' => '2026-12-23T02:00:00Z', 'newItems' => 2, 'learningUntil' => null], 'Script status wrong');
    $e(count($services['alertChannels']['channels']) === 1 && $services['alertChannels']['channels'][0]['lastError'] === 'http_404'
        && !array_key_exists('url', $services['alertChannels']['channels'][0]), 'Channel status wrong');
    $e($services['virtualPatches'] === ['available' => 3, 'version' => 'vp-1'] && $services['uptime'] === null, 'Patch status of the old field wrong: ' . json_encode($services['virtualPatches']));
    $e(is_int($status['local']['offsiteFailed']) && array_key_exists('virtualPatches', $status['local']), 'Local status fields missing: ' . json_encode($status['local']));
    $t->backend = static fn (string $path): ?array => $path === '/v1/services/status' ? [200, ['virtualPatches' => ['available' => 5, 'active' => 2, 'version' => 'vp-2']]] : null;
    $e($cloudStatus->get(true)['services']['virtualPatches'] === ['available' => 5, 'version' => 'vp-2'], 'Available patch count not preferred over the old field');
    $t->backend = null;

    $shape = static fn (string $normalized): string => hash('sha256', $normalized);
    $e(ScriptExtractor::shapeHash("var a = \"x\\\"y\"; var b = 'it\\'s'; var c = `t \${1}`;\n n = 42.5 + 7;") === $shape("vara=\"\";varb='';varc=``;n=0+0;"), 'Shape hash wrong');
    $e(ScriptExtractor::shapeHash("window.dataLayer = window.dataLayer || []; gtag('config', 'G-1');")
        === ScriptExtractor::shapeHash("window.dataLayer=window.dataLayer||[];\n\tgtag('config','G-999');"), 'Shape hash depends on values or whitespace');
    $e(ScriptExtractor::shapeHash(" \n\t ") === null && ScriptExtractor::shapeHash('a1b = 2') === $shape('a1b=0'), 'Shape hash edge cases wrong');
    $html = '<html><head><script src="/theme/app.js?v=3"></script><script type="module" src="//cdn.example/m.js" integrity="sha384-x"></script>'
        . '<script type="application/ld+json">{"a":1}</script><!-- <script src="https://commented.example/x.js"></script> -->'
        . '<script TYPE="text/javascript">var id = 123;</script><script src="https://pay.example/sdk.js#frag" integrity="">ignored()</script>'
        . '<script src="rel/x.js"></script><script src="javascript:alert(1)"></script><script src="/theme/app.js?v=3"></script>'
        . '<script>if (a < b) { x = "</div>"; }</script><script type="text/template"><b>t</b></script></head></html>';
    $extracted = ScriptExtractor::extract($html, 'https://shop.example/checkout/confirm');
    $e($extracted['scripts'] === [
        ['src' => 'https://shop.example/theme/app.js?v=3', 'integrity' => false],
        ['src' => 'https://cdn.example/m.js', 'integrity' => true],
        ['src' => 'https://pay.example/sdk.js', 'integrity' => false],
        ['src' => 'https://shop.example/checkout/rel/x.js', 'integrity' => false],
    ], 'Extracted scripts wrong: ' . json_encode($extracted['scripts']));
    $e($extracted['inline'] === [$shape('varid=0;'), $shape('if(a<b){x="";}')], 'Extracted inline shapes wrong: ' . json_encode($extracted['inline']));

    $db->executeStatement('DELETE FROM s25_guard25_state WHERE state_key = :k', ['k' => ScriptInventory::STATE_KEY]);
    $inventory = new ScriptInventory($cloud, $state, $db, $entitlements);
    $collector = new ScriptCollector($inventory, $entitlements);
    $page = static function (string $route, string $body = '<script src="https://cdn.example/a.js"></script><script>var x = 1;</script>', string $type = 'text/html; charset=UTF-8', string $method = 'GET', int $status = 200) use ($t, $collector): void {
        $request = Request::create('https://shop.example/checkout/confirm?token=secret', $method);
        $request->attributes->set('_route', $route);
        $response = new Response($body, $status, ['Content-Type' => $type]);
        $collector->onResponse(new ResponseEvent($t->kernel, $request, HttpKernelInterface::MAIN_REQUEST, $response));
        $collector->onTerminate(new TerminateEvent($t->kernel, $request, $response));
    };
    $t->backend = static fn (string $path): ?array => $path === '/v1/scripts/report' ? [204, []] : null;
    $t->backendRequests = [];
    $page('frontend.checkout.confirm.page');
    $report = $calls('/v1/scripts/report')[0]['body'] ?? null;
    $e(is_array($report) && count($report['pages']) === 1 && $report['pages'][0]['page'] === 'checkout' && $report['pages'][0]['url'] === 'https://shop.example/checkout/confirm'
        && $report['pages'][0]['scripts'] === [['src' => 'https://cdn.example/a.js', 'integrity' => false]] && $report['pages'][0]['inline'] === [$shape('varx=0;')]
        && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $report['pages'][0]['observedAt']) === 1, 'Script report wrong: ' . json_encode($report));
    $t->backendRequests = [];
    $page('frontend.checkout.confirm.page', '<script src="https://evil.example/skim.js"></script>');
    $page('frontend.checkout.cart.page');
    $observed = $state->get(ScriptInventory::STATE_KEY);
    $e($calls('/v1/scripts/report') === [] && ($observed['pages']['checkout']['scripts'][0]['src'] ?? null) === 'https://cdn.example/a.js' && isset($observed['pages']['cart']),
        'Page observed again within 10 minutes or report sent too early');
    foreach ([['frontend.account.profile.page'], ['frontend.home.page', 'x', 'application/json'], ['frontend.home.page', 'x', 'text/html', 'POST'], ['frontend.home.page', 'x', 'text/html', 'GET', 404]] as $args) {
        $page(...$args);
    }
    $e(!isset($state->get(ScriptInventory::STATE_KEY)['pages']['home']), 'Unsupported response recorded');
    $observed['pages']['checkout']['observedAt'] = time() - 3600;
    $observed['lastReportAt'] = time() - 1000;
    $observed['lastAttemptAt'] = time() - 1000;
    $state->set(ScriptInventory::STATE_KEY, $observed);
    $page('frontend.checkout.confirm.page', '<script src="https://evil.example/skim.js"></script>');
    $pages = array_column($calls('/v1/scripts/report')[0]['body']['pages'] ?? [], 'scripts', 'page');
    $e(($pages['checkout'][0]['src'] ?? null) === 'https://evil.example/skim.js' && isset($pages['cart']), 'Changed inventory not reported');
    $t->license($without(Feature::SCRIPT_MONITORING));
    $t->backendRequests = [];
    $observed = $state->get(ScriptInventory::STATE_KEY);
    $observed['pages']['checkout']['observedAt'] = time() - 3600;
    $observed['lastReportAt'] = 0;
    $observed['lastAttemptAt'] = 0;
    $state->set(ScriptInventory::STATE_KEY, $observed);
    $page('frontend.checkout.confirm.page', '<script src="https://other.example/x.js"></script>');
    $e($calls('/v1/scripts/report') === [] && $state->get(ScriptInventory::STATE_KEY)['pages']['checkout']['scripts'][0]['src'] === 'https://evil.example/skim.js', 'Scripts collected without the feature');
    $t->license();
    $page('frontend.checkout.confirm.page', '<script src="https://cdn.example/a.js"></script>', 'text/html', 'GET', 200);
    $state->set(ScriptInventory::STATE_KEY, $observed);
    $request = Request::create('https://shop.example/checkout/confirm');
    $request->attributes->set('_route', 'frontend.checkout.confirm.page');
    $collector->onResponse(new ResponseEvent($t->kernel, $request, HttpKernelInterface::MAIN_REQUEST, new \Symfony\Component\HttpFoundation\StreamedResponse(static function (): void {}, 200, ['Content-Type' => 'text/html'])));
    $t->backend = null;

    $t->backend = static fn (string $path): ?array => match ($path) {
        '/v1/scripts/list' => [200, ['learningUntil' => '2026-12-24T10:00:00Z', 'lastReportAt' => '2026-12-23T10:00:00Z',
            'scripts' => [
                ['src' => 'https://cdn.example/a.js', 'host' => 'cdn.example', 'pages' => ['checkout', 'BAD'], 'integrity' => false, 'status' => 'new', 'reason' => null, 'approvedAt' => null,
                    'sha256' => str_repeat('a', 64), 'changedAt' => null, 'firstSeenAt' => '2026-12-23T09:00:00Z', 'lastSeenAt' => '2026-12-23T10:00:00Z'],
                ['src' => 'javascript:alert(1)', 'host' => 'x'],
            ],
            'inline' => [['page' => 'checkout', 'hash' => str_repeat('b', 64), 'status' => 'approved', 'reason' => 'Consent banner'], ['page' => 'checkout', 'hash' => 'nothex']]]],
        '/v1/scripts/approve' => [204, []],
        default => null,
    };
    [$s, $body] = $t->request($api . 'scripts', token: $token, method: 'GET');
    $e($s === 200 && $body['outcome'] === 'ok' && count($body['inventory']['scripts']) === 1 && $body['inventory']['scripts'][0]['pages'] === ['checkout']
        && count($body['inventory']['inline']) === 1 && $body['inventory']['inline'][0]['status'] === 'approved' && is_array($body['local']['pages'] ?? null), 'Script list wrong: ' . json_encode($body));
    $before = $t->auditCount('scripts.approval_changed');
    $t->backendRequests = [];
    [$s, $body] = $t->request($api . 'scripts/approve', ['items' => [['host' => 'cdn.example']], 'approved' => true], $token);
    $e($s === 400 && $calls('/v1/scripts/approve') === [], 'Approval without a reason accepted');
    [$s] = $t->request($api . 'scripts/approve', ['items' => [['host' => 'cdn.example', 'src' => 'https://cdn.example/a.js']], 'approved' => true, 'reason' => 'Payment SDK'], $token);
    $e($s === 400, 'Item with two keys accepted');
    [$s] = $t->request($api . 'scripts/approve', ['items' => array_fill(0, 51, ['host' => 'cdn.example']), 'approved' => false], $token);
    $e($s === 400, 'More than 50 items accepted');
    $editor = $t->createUser(false, ['s25_guard25:read', 's25_guard25:update']);
    [, $editorAuth] = $t->login($editor['username'], $editor['password']);
    [$s, $body] = $t->request($api . 'scripts/approve', ['items' => [['host' => 'cdn.example']], 'approved' => true, 'reason' => 'Payment SDK'], (string) ($editorAuth['access_token'] ?? ''));
    $e($s === 403 && $calls('/v1/scripts/approve') === [], 'Non-admin approved a script: ' . $s);
    $notificationsBefore = (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE subject LIKE '%Storefront Script Approval Changed%'");
    [$s, $body] = $t->request($api . 'scripts/approve', ['items' => [['host' => 'cdn.example'], ['inline' => str_repeat('c', 64)]], 'approved' => true, 'reason' => '  Payment   provider SDK '], $token);
    $sent = $calls('/v1/scripts/approve')[0]['body'] ?? null;
    $e($s === 200 && $sent === ['items' => [['host' => 'cdn.example'], ['inline' => str_repeat('c', 64)]], 'approved' => true, 'reason' => 'Payment provider SDK'], 'Approval not sent: ' . json_encode($sent));
    $e($t->auditCount('scripts.approval_changed') === $before + 1, 'Approval not audited');
    $e((int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE subject LIKE '%Storefront Script Approval Changed%'") > $notificationsBefore, 'Approval not alerted');
    $t->backendRequests = [];
    [$s] = $t->request($api . 'scripts/approve', ['items' => [['src' => 'https://cdn.example/a.js']], 'approved' => false], $token);
    $e($s === 200 && ($calls('/v1/scripts/approve')[0]['body'] ?? null) === ['items' => [['src' => 'https://cdn.example/a.js']], 'approved' => false], 'Unapproval wrong');
    $t->license($without(Feature::SCRIPT_MONITORING));
    [$s, $body] = $t->request($api . 'scripts', token: $token, method: 'GET');
    $e($s === 403 && ($body['error'] ?? null) === 'feature_not_in_plan', 'Script list readable without the feature');
    $t->license();
    $t->backend = null;

    $patchId = 'VP-TEST-' . strtoupper(bin2hex(random_bytes(3)));
    $errorId = 'VP-ERR-' . strtoupper(bin2hex(random_bytes(3)));
    $marker = 's25vp' . bin2hex(random_bytes(3));
    $signed = $t->signRules(['version' => 'vp-test', 'vpatches' => [
        ['id' => $patchId, 'title' => 'Test patch', 'cve' => 'CVE-2026-1234', 'severity' => 'critical', 'methods' => ['post'], 'path' => '#^/store-api/' . $marker . '#i', 'query' => '#evil#', 'body' => null, 'headers' => null],
        ['id' => $patchId . '-B', 'title' => 'Body patch', 'cve' => null, 'severity' => 'high', 'methods' => [], 'path' => '#^/_fragment/' . $marker . '-body$#', 'query' => null, 'body' => '#<script>#i', 'headers' => ['x-test' => '#^attack$#']],
        ['id' => $errorId, 'title' => 'Broken', 'severity' => 'low', 'methods' => [], 'path' => '#^/' . $marker . '-err(#', 'query' => null, 'body' => null, 'headers' => null],
        ['id' => 'bad delimiter', 'title' => 'x', 'severity' => 'high', 'methods' => [], 'path' => '/x/'],
        ['id' => 'VP-BAD-FLAGS', 'title' => 'x', 'severity' => 'high', 'methods' => [], 'path' => '#x#e'],
        ['id' => 'VP-LONG', 'title' => 'x', 'severity' => 'high', 'methods' => [], 'path' => '#' . str_repeat('a', 2000) . '#'],
    ]]);
    $t->rules($signed);
    $rules = $container->get(DetectionRules::class);
    $e(array_column($rules->virtualPatches(), 'id') === [$patchId, $patchId . '-B', $errorId] && $rules->virtualPatches()[0]['methods'] === ['POST'], 'Virtual patches parsed wrong: ' . json_encode(array_column($rules->virtualPatches(), 'id')));
    $ip = '198.51.100.' . random_int(10, 250);
    $t->set('trustedNetworks', $ip . '/32');
    $blockedBefore = $t->auditCount('firewall.virtual_patch_blocked');
    [$s, $body] = $t->request('/store-api/' . $marker . '/x?a=evil', ['q' => 1], ip: $ip);
    $e($s === 403 && $body === ['errors' => [['status' => '403', 'code' => 'GUARD25_REQUEST_BLOCKED']]], 'Virtual patch did not block: ' . $s . ' ' . json_encode($body));
    [$s] = $t->request('/store-api/' . $marker . '/x?a=%65vil', ['q' => 1], ip: $ip);
    $e($s === 403, 'URL-encoded query not matched');
    $e($t->auditCount('firewall.virtual_patch_blocked') === $blockedBefore + 1, 'Virtual patch block not rate-limited in the audit');
    $last = json_decode((string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'firewall.virtual_patch_blocked' ORDER BY id DESC LIMIT 1"), true);
    $e(($last['target'] ?? null) === $patchId && ($last['method'] ?? null) === 'POST' && ($last['client_ip'] ?? null) === $ip && ($last['path'] ?? null) === '/store-api/' . $marker . '/x', 'Block audit wrong: ' . json_encode($last));
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_ip_ban WHERE ip = :ip', ['ip' => $ip]) === 0, 'Virtual patch banned the address');
    $blocked = static fn (?array $body): bool => ($body['errors'][0]['code'] ?? null) === 'GUARD25_REQUEST_BLOCKED';
    [, $body] = $t->request('/store-api/' . $marker . '/x?a=good', ['q' => 1], ip: $ip);
    $e(!$blocked($body), 'Request without the query pattern blocked');
    [, $body] = $t->request('/store-api/' . $marker . '/x?a=evil', method: 'GET', ip: $ip);
    $e(!$blocked($body), 'Other method blocked');
    $plain = $t->kernel->handle(Request::create('/_fragment/' . $marker . '-body', 'POST', [], [], [], ['REMOTE_ADDR' => $ip, 'HTTP_HOST' => 'localhost', 'HTTP_X_TEST' => 'attack', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'], 'comment=%3Cscript%3Ealert(1)'));
    $e($plain->getStatusCode() === 403 && $plain->getContent() === 'Forbidden' && str_starts_with((string) $plain->headers->get('Content-Type'), 'text/plain'), 'Body patch did not block with a plain 403: ' . $plain->getStatusCode() . ' ' . substr((string) $plain->getContent(), 0, 200) . ' ' . $plain->headers->get('Content-Type'));
    $plain = $t->kernel->handle(Request::create('/_fragment/' . $marker . '-body', 'POST', [], [], [], ['REMOTE_ADDR' => $ip, 'HTTP_HOST' => 'localhost', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'], 'comment=%3Cscript%3Ealert(1)'));
    $e($plain->getContent() !== 'Forbidden', 'Missing header matched');
    $broken = $t->kernel->handle(Request::create('/_fragment/' . $marker . '-err', 'GET', [], [], [], ['REMOTE_ADDR' => $ip, 'HTTP_HOST' => 'localhost']));
    $t->kernel->handle(Request::create('/_fragment/' . $marker . '-err', 'GET', [], [], [], ['REMOTE_ADDR' => $ip, 'HTTP_HOST' => 'localhost']));
    $errorRows = (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_audit WHERE event = 'firewall.virtual_patch_error' AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.target')) = :id", ['id' => $errorId]);
    $e($broken->getContent() !== 'Forbidden' && $errorRows === 1, 'Broken pattern did not fail open or was not logged once: ' . $errorRows);
    $t->license($without(Feature::VIRTUAL_PATCHING));
    [, $body] = $t->request('/store-api/' . $marker . '/x?a=evil', ['q' => 1], ip: $ip);
    $e(!$blocked($body), 'Virtual patch enforced without the feature');
    $t->license();
    $t->set('trustedNetworks', ' ');
    $stored = $state->get(DetectionRules::STATE_KEY);
    $stored['fetchedAt'] = time() - 30000;
    $state->set(DetectionRules::STATE_KEY, $stored);
    $e($rules->refreshDue(DetectionRules::VIRTUAL_PATCH_REFRESH_SECONDS) && !$rules->refreshDue(), 'Refresh interval wrong');
    $t->rules();

    foreach (['short' => true, str_repeat('ab', 20) => true, 'SECRET_PLACEHOLDER' => true, 'def00000bb5acb32b54ff8ee130270586eec0e878f7337dc7a837acc31d3ff00f93a56b595448b4b29664847dd51991b3314ff65aeeeb761a133b0ec0e070433bff08e48' => true,
        bin2hex(random_bytes(24)) => false] as $candidate => $weak) {
        $e(HardeningFacts::secretWeak((string) $candidate) === $weak, 'Secret strength wrong for a ' . strlen((string) $candidate) . ' character secret');
    }
    $appSecret = 'S3cr3t-' . bin2hex(random_bytes(20));
    $http = new MockHttpClient(static fn (string $method, string $url): MockResponse => new MockResponse('<html></html>', ['http_code' => 200, 'response_headers' => [
        'Strict-Transport-Security' => ' max-age=300 ', 'X-Frame-Options' => 'SAMEORIGIN', 'Content-Security-Policy' => str_repeat('x', 2500),
    ]]));
    $facts = new HardeningFacts($http, $container->get(SelfCheckToken::class), new MonitorUrl($db), 'dev', true, $appSecret, null,
        ['login' => ['enabled' => false], 'oauth' => ['enabled' => true], 'guest_login' => ['enabled' => false]], false, false);
    $collected = $facts->collect();
    $e($collected['appEnv'] === 'dev' && $collected['appDebug'] === true && $collected['appSecretWeak'] === false && $collected['rateLimiterDisabled'] === ['guest_login', 'login']
        && $collected['adminWorker'] === false && $collected['htmlSanitizer'] === false && is_bool($collected['trustedHostsSet']), 'Hardening facts wrong: ' . json_encode(array_diff_key($collected, ['headers' => 1])));
    $e($collected['headers']['strict-transport-security'] === 'max-age=300' && $collected['headers']['referrer-policy'] === null && strlen((string) $collected['headers']['content-security-policy']) === 2000
        && array_keys($collected['headers']) === HardeningFacts::HEADERS, 'Header facts wrong');
    $failing = new HardeningFacts(new MockHttpClient(static fn (): MockResponse => new MockResponse('', ['error' => 'refused'])), $container->get(SelfCheckToken::class), new MonitorUrl($db),
        'prod', false, $appSecret, ['shop.example'], [], true, true);
    $e($failing->headers() === null && $failing->collect()['trustedHostsSet'] === true, 'Unreachable storefront not reported as unknown');

    $siteBody = null;
    $t->backend = static function (string $path, array $body) use (&$siteBody): ?array {
        if ($path !== CloudScanClient::SITE_PATH) {
            return null;
        }
        $siteBody = $body;

        return [200, ['findings' => [
            ['check' => 'server', 'key' => 'debug', 'id' => 'server.debug_enabled', 'severity' => 'critical', 'item' => 'APP_DEBUG', 'params' => []],
            ['check' => 'server', 'key' => 'rate_limiter', 'id' => 'server.rate_limiter_disabled', 'severity' => 'high', 'item' => 'login', 'params' => ['limiters' => 'guest_login, login']],
            ['check' => 'server', 'key' => 'header:hsts', 'id' => 'headers.hsts_missing', 'severity' => 'medium', 'item' => 'Strict-Transport-Security', 'params' => []],
        ]]];
    };
    $issues = new IssueStore($db);
    $stage = new ServerStateStage($db, new CloudScanClient($cloud), sys_get_temp_dir(), $facts);
    $result = $stage->run(new ScanRun(Uuid::randomHex(), ScanService::MODE_FULL, [], ServerStateStage::getName(), $issues));
    $json = (string) json_encode($siteBody);
    $e($result->outcome === 'done' && is_array($siteBody['hardening'] ?? null) && $siteBody['hardening']['appSecretWeak'] === false && !str_contains($json, $appSecret), 'Hardening not sent or secret leaked');
    $issue = static fn (string $type): array|false => $db->fetchAssociative("SELECT title, subject_id, subject_label, severity FROM s25_guard25_scan_issue WHERE type = :type AND stage = 'server' ORDER BY created_at DESC LIMIT 1", ['type' => $type]);
    $debug = $issue('debug_enabled');
    $limiter = $issue('rate_limiter_disabled');
    $hsts = $issue('hsts_missing');
    $e($debug !== false && $debug['severity'] === 'critical' && $debug['subject_id'] === 'debug' && str_starts_with($debug['title'], 'Debug mode is on'), 'Debug finding wrong: ' . json_encode($debug));
    $e($limiter !== false && $limiter['title'] === 'Shopware rate limiting is switched off for: guest_login, login', 'Limiter finding wrong: ' . json_encode($limiter));
    $e($hsts !== false && $hsts['subject_id'] === 'header:hsts' && str_starts_with($hsts['title'], 'The storefront does not tell browsers'), 'HSTS finding wrong: ' . json_encode($hsts));
    $t->backend = null;
    foreach (['server.app_env_not_prod', 'server.debug_enabled', 'server.https_missing', 'server.trusted_hosts_missing', 'server.app_secret_weak', 'server.rate_limiter_disabled',
        'server.admin_worker_enabled', 'server.html_sanitizer_disabled', 'headers.hsts_missing', 'headers.frame_protection_missing', 'headers.nosniff_missing',
        'headers.referrer_policy_missing', 'headers.csp_missing'] as $id) {
        $title = ScanFindingTexts::siteTitle(['id' => $id, 'severity' => 'high', 'key' => 'x', 'item' => null, 'itemType' => null, 'params' => []]);
        $e(!str_contains($title, 'Security finding from the guard25 service') && ScanFindingTexts::type($id) !== str_replace('.', '_', $id), 'Finding text missing: ' . $id);
    }
}, 'Cloud feature checks passed (rolled back)');
