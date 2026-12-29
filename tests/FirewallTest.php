<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

/*
 * Storefront login protection, attack-probe firewall and site-wide bans (merged from guard25).
 * Run inside the container: php custom/plugins/<plugin folder>/tests/FirewallTest.php
 */
$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $t->set('twoFactorMode', 'disabled');
    $t->set('trustedNetworks', ' ');
    $t->set('probeBlocking', true);
    $t->rules();
    $t->set('neverBanPrivateIps', true);
    $t->set('storefrontLoginProtection', true);
    $t->set('storefrontLoginThreshold', 3);
    $t->set('storefrontLoginWindowMinutes', 15);
    $t->set('banFirstHours', 1);
    $t->set('banRepeatHours', 24);
    $t->set('banPermanentAfter', 3);
    $t->set('banEscalationDays', 30);
    $t->set('notifyStorefrontLockouts', true);
    $ban = static fn (string $ip) => $t->db->fetchAssociative('SELECT * FROM s25_guard25_ip_ban WHERE ip = :ip', ['ip' => $ip]);
    // Storefront requests need a real sales channel domain (the helper's default host is not one).
    $shop = rtrim((string) $t->db->fetchOne("SELECT d.url FROM sales_channel_domain d INNER JOIN sales_channel sc ON sc.id = d.sales_channel_id
        WHERE sc.type_id = UNHEX('8A243080F92E4C719546314B577CF82B') AND d.url LIKE 'http%' ORDER BY d.created_at LIMIT 1"), '/');
    $e(str_starts_with($shop, 'http'), 'Storefront domain fixture required');

    // 1. Attack probe: first request bans the address for the whole shop (storefront, Store API, Admin API).
    $prober = '198.51.100.50';
    [$s] = $t->request($shop . '/.env', method: 'GET', ip: $prober);
    $e($s === 403, 'Probe was not answered with 403: ' . $s);
    $row = $ban($prober);
    $e($row !== false && $row['scope'] === 'site' && $row['reason'] === 'probe' && $row['expires_at'] !== null, 'Probe ban not stored as a temporary site ban');
    $e($t->auditCount('firewall.probe_banned') === 1, 'Probe ban not audited');
    [$s] = $t->request($shop . '/', method: 'GET', ip: $prober);
    $e($s === 403, 'Site ban does not block the storefront: ' . $s);
    [$s, $body] = $t->request('/store-api/context', method: 'GET', ip: $prober);
    $e($s === 403 && ($body['errors'][0]['code'] ?? null) === 'SOLUTION25_GUARD25_IP_BLOCKED', 'Site ban does not block the Store API with JSON');
    [$s] = $t->login('nobody', 'wrong', $prober);
    $e($s === 403, 'Site ban does not block the Administration login: ' . $s);
    $e((int) $t->db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'storefront_login'") === 0, 'Probe bans must not be mailed one by one');

    // 2. Escalation: repeated probes after expiry ban longer, then permanently.
    $t->db->executeStatement('UPDATE s25_guard25_ip_ban SET expires_at = UTC_TIMESTAMP(3) - INTERVAL 1 SECOND WHERE ip = :ip', ['ip' => $prober]);
    $t->request($shop . '/wp-login.php', method: 'GET', ip: $prober);
    $row = $ban($prober);
    $hours = (strtotime($row['expires_at'] . ' UTC') - time()) / 3600;
    $e((int) $row['lockout_count'] === 2 && $hours > 23 && $hours <= 24, 'Second ban is not 24 hours: ' . $hours);
    $t->db->executeStatement('UPDATE s25_guard25_ip_ban SET expires_at = UTC_TIMESTAMP(3) - INTERVAL 1 SECOND WHERE ip = :ip', ['ip' => $prober]);
    $t->request($shop . '/phpmyadmin/', method: 'GET', ip: $prober);
    $row = $ban($prober);
    $e((int) $row['lockout_count'] === 3 && $row['expires_at'] === null, 'Third ban is not permanent');

    // 3. Exemptions: the scan's self-check, trusted networks and private addresses are never banned.
    $token = $t->kernel->getContainer()->get(\Solu1Guard25\Scanner\SelfCheckToken::class)->create('/.env');
    [$s] = $t->request($shop . '/.env', method: 'GET', ip: '198.51.100.51', headers: ['X-S25-Guard25-Self-Check' => $token]);
    $e($ban('198.51.100.51') === false, 'Self-check request was banned (status ' . $s . ')');
    [$s] = $t->request($shop . '/.env', method: 'GET', ip: '198.51.100.52', headers: ['X-S25-Guard25-Self-Check' => 'forged']);
    $e($ban('198.51.100.52') !== false, 'Forged self-check token was accepted');
    $t->request($shop . '/wp-login.php', method: 'GET', ip: '198.51.100.55', headers: ['X-S25-Guard25-Self-Check' => $token]);
    $e($ban('198.51.100.55') !== false, 'Self-check token accepted for a path the scan did not request');
    $t->set('trustedNetworks', '198.51.100.53/32');
    $t->request($shop . '/.git/config', method: 'GET', ip: '198.51.100.53');
    $e($ban('198.51.100.53') === false, 'Trusted network was banned');
    $t->request($shop . '/.git/config', method: 'GET', ip: '10.1.2.3');
    $e($ban('10.1.2.3') === false, 'Private address was banned');
    $t->set('trustedNetworks', ' ');
    $t->set('probeBlocking', false);
    $t->request($shop . '/.env', method: 'GET', ip: '198.51.100.54');
    $e($ban('198.51.100.54') === false, 'Probe blocking switched off still banned');
    $t->set('probeBlocking', true);

    // 4. Storefront login brute force: the request that reaches the threshold already gets 403; only login/account routes are blocked.
    $key = (string) $t->db->fetchOne("SELECT access_key FROM sales_channel WHERE type_id = UNHEX('8A243080F92E4C719546314B577CF82B') LIMIT 1");
    $e($key !== '', 'Storefront sales channel fixture required');
    $guesser = '198.51.100.60';
    $login = static fn (string $ip) => $t->request('/store-api/account/login', ['email' => 's25-nobody@example.invalid', 'password' => 'wrong'], ip: $ip, headers: ['sw-access-key' => $key]);
    [$s1] = $login($guesser);
    [$s2] = $login($guesser);
    $e($s1 !== 403 && $s2 !== 403, "Blocked before the threshold: $s1/$s2");
    [$s3, $b3] = $login($guesser);
    $e($s3 === 403 && ($b3['errors'][0]['code'] ?? null) === 'SOLUTION25_GUARD25_IP_BLOCKED', 'Third failure was not answered with 403: ' . $s3);
    $row = $ban($guesser);
    $e($row !== false && $row['scope'] === 'login' && $row['reason'] === 'brute_force', 'Storefront ban not stored with login scope');
    [$s] = $login($guesser);
    $e($s === 403, 'Banned address can still try storefront logins: ' . $s);
    [$s] = $t->request('/store-api/context', method: 'GET', ip: $guesser, headers: ['sw-access-key' => $key]);
    $e($s !== 403, 'Login ban blocks the rest of the Store API: ' . $s);
    $e($t->auditCount('storefront_login.ip_locked') === 1, 'Storefront ban not audited');
    $e((int) $t->db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'storefront_login'") >= 1, 'Storefront ban alert not queued');
    [$s] = $login('203.0.113.61');
    $e($s !== 403, 'Ban affected another address: ' . $s);

    // 5. Security Center API: manual site ban, own address refused, unban clears failures.
    $bannedBefore = $t->auditCount('firewall.ip_banned');
    $unbannedBefore = $t->auditCount('firewall.ip_unbanned');
    $user = $t->createUser(true);
    [, $auth] = $t->login($user['username'], $user['password'], '203.0.113.9');
    $token = $auth['access_token'] ?? null;
    $e(is_string($token), 'Administrator login failed');
    [$s] = $t->request('/api/_action/s25-guard25/firewall/ban', ['ip' => '198.51.100.70', 'hours' => 2, 'note' => 'test'], $token, ip: '203.0.113.9');
    $e($s === 200 && $ban('198.51.100.70')['scope'] === 'site', 'Manual ban failed: ' . $s);
    [$s] = $t->request('/api/_action/s25-guard25/firewall/ban', ['ip' => '203.0.113.9'], $token, ip: '203.0.113.9');
    $e($s === 400, 'Banning the own address was not refused: ' . $s);
    [$s, $list] = $t->request('/api/_action/s25-guard25/firewall', token: $token, method: 'GET', ip: '203.0.113.9');
    $e($s === 200 && in_array('198.51.100.70', array_column($list['bans'], 'ip'), true) && $list['failures'] !== [], 'Ban list incomplete');
    [$s] = $t->request('/api/_action/s25-guard25/firewall/unban', ['ip' => $guesser], $token, ip: '203.0.113.9');
    $e($s === 200 && $ban($guesser) === false, 'Unban failed');
    $e((int) $t->db->fetchOne('SELECT COUNT(*) FROM s25_guard25_storefront_failure WHERE ip = :ip', ['ip' => $guesser]) === 0, 'Unban kept the failures');
    $e($t->auditCount('firewall.ip_banned') === $bannedBefore + 1 && $t->auditCount('firewall.ip_unbanned') === $unbannedBefore + 1, 'Manual ban/unban not audited');

    // Non-administrator without the update privilege cannot ban.
    $viewer = $t->createUser(false, ['s25_guard25:read']);
    [, $viewerAuth] = $t->login($viewer['username'], $viewer['password'], '203.0.113.10');
    [$s] = $t->request('/api/_action/s25-guard25/firewall/ban', ['ip' => '198.51.100.71'], $viewerAuth['access_token'] ?? '', ip: '203.0.113.10');
    $e($s === 403, 'Read-only user could ban: ' . $s);
}, 'Firewall checks passed (rolled back)');
