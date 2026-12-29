<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Content\ExecutableContentDiff;
use Solu1Guard25\License\Feature;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    foreach (['twoFactorMode' => 'disabled', 'sensitiveActions' => false, 'protectLogin' => false, 'leakedPasswordCheck' => false, 'adminAllowlistEnabled' => false,
        'notificationsEnabled' => true, 'notifyShopChanges' => true, 'notificationMinSeverity' => 'low'] as $k => $v) {
        $t->set($k, $v);
    }
    $count = static fn (string $event) => (int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_audit WHERE event = :e', ['e' => $event]);
    $last = static fn (string $event) => json_decode((string) $db->fetchOne('SELECT context FROM s25_guard25_audit WHERE event = :e ORDER BY id DESC LIMIT 1', ['e' => $event]), true) ?: [];
    $alerts = static fn () => (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'shop_change'");

    $e(ExecutableContentDiff::added('', '<p>Hello</p>') === [], 'Harmless text flagged');
    $e(count(ExecutableContentDiff::added('<p>a</p>', '<p>a</p><script>x()</script>')) === 1, 'Added script tag not found');
    $e(ExecutableContentDiff::added('<script>x()</script>', '<p>b</p><script>x()</script>') === [], 'Existing script reported again');
    $e(count(ExecutableContentDiff::added('', '<img src=x onerror="fetch(1)">')) === 1, 'Inline handler not found');
    $e(count(ExecutableContentDiff::added('', '{"content":{"value":"<iframe src=\"https://evil.example.net\"></iframe>"}}')) === 1, 'Markup inside JSON not found');
    $tags = ExecutableContentDiff::added('', '<script src="https://evil.example.net/s.js"></script><script src="https://cdn.shop.example/a.js"></script>');
    $e(ExecutableContentDiff::foreignHosts($tags, ['shop.example']) === ['evil.example.net'], 'Foreign host detection wrong');

    $admin = $t->createUser(true);
    [, $auth] = $t->login($admin['username'], $admin['password']);
    $token = $auth['access_token'];

    $pageId = Uuid::randomHex();
    $slotId = Uuid::randomHex();
    [$s, $body] = $t->request('/api/cms-page', ['id' => $pageId, 'name' => 's25 test page', 'type' => 'landingpage', 'sections' => [[
        'position' => 0, 'type' => 'default', 'blocks' => [['position' => 0, 'type' => 'text', 'sectionPosition' => 'main',
            'slots' => [['id' => $slotId, 'type' => 'text', 'slot' => 'content', 'config' => ['content' => ['source' => 'static', 'value' => '<p>Hi</p>']]]]]],
    ]]], $token);
    $e($s === 204, 'CMS page creation failed: ' . $s . json_encode($body));
    $before = $alerts();
    [$s, $body] = $t->request('/api/cms-slot/' . $slotId, ['config' => ['content' => ['source' => 'static', 'value' => '<p>Hi</p><script src="https://evil.example.net/skim.js"></script>']]], $token, 'PATCH');
    $e($s === 204, 'CMS slot update failed: ' . $s . json_encode($body));
    $c = $last('content.script_injected');
    $e(($c['severity'] ?? '') === 'critical' && str_contains($c['new_value'] ?? '', 'evil.example.net') && ($c['actor_id'] ?? '') === $admin['id']
        && str_contains($c['target'] ?? '', 'cms_slot_translation'), 'CMS script injection not detected: ' . json_encode($c));
    $e($alerts() > $before && (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'shop_change' AND severity = 'critical'") > 0, 'No alert for the script injection');
    $before = $count('content.script_injected');
    [$s] = $t->request('/api/cms-slot/' . $slotId, ['config' => ['content' => ['source' => 'static', 'value' => '<p>Hello</p><script src="https://evil.example.net/skim.js"></script>']]], $token, 'PATCH');
    $e($s === 204 && $count('content.script_injected') === $before, 'Unchanged script reported again');

    $mailTpl = $db->fetchAssociative('SELECT LOWER(HEX(mail_template_id)) AS id, content_html FROM mail_template_translation LIMIT 1');
    if ($mailTpl) {
        [$s] = $t->request('/api/mail-template/' . $mailTpl['id'], ['contentHtml' => $mailTpl['content_html'] . '<a href="#" onclick="steal()">x</a>'], $token, 'PATCH');
        $e($s === 204, 'Mail template update failed: ' . $s);
        $c = $last('content.script_injected');
        $e(str_contains($c['target'] ?? '', 'mail_template_translation') && str_contains($c['changes'] ?? '', 'onclick') && ($c['severity'] ?? '') === 'high', 'Mail template injection not detected: ' . json_encode($c));
    }

    $theme = $db->fetchAssociative('SELECT LOWER(HEX(id)) AS id, config_values FROM theme LIMIT 1');
    if ($theme) {
        $values = json_decode((string) ($theme['config_values'] ?? ''), true) ?: [];
        $values['sw-custom-s25'] = ['value' => '<script>steal()</script>'];
        [$s, $body] = $t->request('/api/theme/' . $theme['id'], ['configValues' => $values], $token, 'PATCH');
        $e($s === 204, 'Theme update failed: ' . $s . json_encode($body));
        $c = $last('content.script_injected');
        $e(str_contains($c['target'] ?? '', 'theme'), 'Theme configuration injection not detected: ' . json_encode($c));
    }

    [$s] = $t->request('/api/_action/system-config/batch', ['null' => ['core.mailerSettings.host' => 'smtp.attacker.example', 'core.mailerSettings.password' => 'Sup3rSecret!']], $token);
    $e($s === 204, 'Mailer settings save failed: ' . $s);
    $rows = $db->fetchFirstColumn("SELECT context FROM s25_guard25_audit WHERE event = 'shop.setting_changed' ORDER BY id DESC LIMIT 2");
    $joined = implode("\n", $rows);
    $e(str_contains($joined, 'smtp.attacker.example') && str_contains($joined, 'core.mailerSettings.password') && str_contains($joined, 'not recorded'), 'Mailer change not audited: ' . $joined);
    $e(!str_contains($joined, 'Sup3rSecret!'), 'SMTP password leaked into the audit log');
    $e(!str_contains((string) $db->fetchOne("SELECT GROUP_CONCAT(body_text) FROM s25_guard25_notification WHERE type = 'shop_change'"), 'Sup3rSecret!'), 'SMTP password leaked into an email');
    $before = $count('shop.setting_changed');
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => ['core.mailerSettings.host' => 'smtp.attacker.example']], $token);
    $e($s === 204 && $count('shop.setting_changed') === $before, 'Unchanged mailer setting reported');
    [$s] = $t->request('/api/_action/system-config/batch', ['null' => ['core.basicInformation.email' => 'shop-' . bin2hex(random_bytes(3)) . '@attacker.example']], $token);
    $e($s === 204 && str_contains($last('shop.setting_changed')['setting'] ?? '', 'core.basicInformation.email'), 'Shop email change not audited');
    $hostRow = $db->fetchOne("SELECT LOWER(HEX(id)) FROM system_config WHERE configuration_key = 'core.mailerSettings.host' AND sales_channel_id IS NULL");
    [$s, $body] = $t->request('/api/system-config/' . $hostRow, ['configurationValue' => 'smtp.dal-attacker.example'], $token, 'PATCH');
    $e($s === 204, 'Mailer setting entity update failed: ' . $s . json_encode($body));
    $c = $last('shop.setting_changed');
    $e(($c['new_value'] ?? '') === 'smtp.dal-attacker.example' && ($c['old_value'] ?? '') === 'smtp.attacker.example' && ($c['severity'] ?? '') === 'critical',
        'Mailer change over the entity API not audited: ' . json_encode($c));
    $before = $count('shop.setting_changed');
    [$s] = $t->request('/api/system-config', ['id' => Uuid::randomHex(), 'configurationKey' => 'core.mailerSettings.password', 'configurationValue' => 'Dal5ecret!x'], $token);
    $e($s === 204 && $count('shop.setting_changed') > $before && !str_contains(json_encode($last('shop.setting_changed')), 'Dal5ecret!x'),
        'SMTP password written over the entity API not audited or leaked: ' . $s);

    $category = $db->fetchOne('SELECT LOWER(HEX(id)) FROM category LIMIT 1');
    [$s, $body] = $t->request('/api/category/' . $category, ['slotConfig' => [Uuid::randomHex() => ['content' => ['source' => 'static', 'value' => '<script src="https://evil.example.net/cat.js"></script>']]]], $token, 'PATCH');
    $e($s === 204, 'Category layout override failed: ' . $s . json_encode($body));
    $c = $last('content.script_injected');
    $e(str_contains($c['target'] ?? '', 'category_translation') && ($c['severity'] ?? '') === 'critical', 'Script in a category layout override not detected: ' . json_encode($c));

    $pm = $db->fetchAssociative('SELECT LOWER(HEX(id)) AS id, active, handler_identifier FROM payment_method LIMIT 1');
    [$s] = $t->request('/api/payment-method/' . $pm['id'], ['active' => !$pm['active']], $token, 'PATCH');
    $e($s === 204, 'Payment method update failed: ' . $s);
    $e(in_array($last('shop.payment_method_changed')['changes'] ?? '', ['Activated', 'Deactivated'], true), 'Payment method toggle not audited');
    $db->executeStatement('UPDATE payment_method SET handler_identifier = :h WHERE id = :id', ['h' => 'Acme\\Original\\Handler', 'id' => Uuid::fromHexToBytes($pm['id'])]);
    $handler = Shopware\Core\Checkout\Payment\Cart\PaymentHandler\DefaultPayment::class;
    [$s, $body] = $t->request('/api/payment-method/' . $pm['id'], ['handlerIdentifier' => $handler], $token, 'PATCH');
    if ($s === 204) {
        $c = $last('shop.payment_method_changed');
        $e(($c['severity'] ?? '') === 'critical' && ($c['old_value'] ?? '') === 'Acme\\Original\\Handler', 'Payment handler change not audited: ' . json_encode($c));
    }
    $newPm = Uuid::randomHex();
    [$s, $body] = $t->request('/api/payment-method', ['id' => $newPm, 'name' => 's25 test payment', 'technicalName' => 's25_test_' . substr($newPm, 0, 8), 'active' => true], $token);
    $e($s === 204, 'Payment method creation failed: ' . $s . json_encode($body));
    $e(str_starts_with($last('shop.payment_method_changed')['changes'] ?? '', 'Payment method created'), 'Payment method creation not audited');
    [$s] = $t->request('/api/payment-method/' . $newPm, [], $token, 'DELETE');
    $e($s === 204 && ($last('shop.payment_method_changed')['changes'] ?? '') === 'Payment method deleted', 'Payment method deletion not audited: ' . $s);

    $sm = $db->fetchAssociative('SELECT LOWER(HEX(id)) AS id, active FROM shipping_method LIMIT 1');
    [$s] = $t->request('/api/shipping-method/' . $sm['id'], ['active' => !$sm['active']], $token, 'PATCH');
    $e($s === 204 && in_array($last('shop.shipping_method_changed')['changes'] ?? '', ['Activated', 'Deactivated'], true), 'Shipping method toggle not audited: ' . $s);

    $dom = $db->fetchAssociative('SELECT LOWER(HEX(sales_channel_id)) sc, LOWER(HEX(language_id)) lang, LOWER(HEX(currency_id)) cur, LOWER(HEX(snippet_set_id)) ss FROM sales_channel_domain LIMIT 1');
    $domainId = Uuid::randomHex();
    $url = 'https://phish-' . substr(Uuid::randomHex(), 0, 6) . '.example';
    [$s] = $t->request('/api/sales-channel-domain', ['id' => $domainId, 'salesChannelId' => $dom['sc'], 'languageId' => $dom['lang'], 'currencyId' => $dom['cur'], 'snippetSetId' => $dom['ss'], 'url' => $url], $token);
    $e($s === 204, 'Domain creation failed: ' . $s);
    $c = $last('shop.domain_changed');
    $e(($c['severity'] ?? '') === 'critical' && ($c['new_value'] ?? '') === $url, 'Domain addition not audited: ' . json_encode($c));
    [$s] = $t->request('/api/sales-channel-domain/' . $domainId, ['url' => $url . '/de'], $token, 'PATCH');
    $e($s === 204 && ($last('shop.domain_changed')['changes'] ?? '') === 'Domain changed', 'Domain change not audited: ' . $s);
    [$s] = $t->request('/api/sales-channel-domain/' . $domainId, [], $token, 'DELETE');
    $e($s === 204 && ($last('shop.domain_changed')['changes'] ?? '') === 'Domain removed', 'Domain removal not audited: ' . $s);

    $sc = $db->fetchAssociative('SELECT LOWER(HEX(id)) AS id, active FROM sales_channel LIMIT 1');
    [$s] = $t->request('/api/sales-channel/' . $sc['id'], ['active' => !$sc['active']], $token, 'PATCH');
    $e($s === 204 && in_array($last('shop.sales_channel_changed')['changes'] ?? '', ['Activated', 'Deactivated'], true), 'Sales channel toggle not audited: ' . $s);
    [$s] = $t->request('/api/sales-channel/' . $sc['id'], ['accessKey' => Shopware\Core\Framework\Api\Util\AccessKeyHelper::generateAccessKey('sales-channel')], $token, 'PATCH');
    $e($s === 204 && ($last('shop.sales_channel_changed')['changes'] ?? '') === 'Store API access key changed', 'Access key change not audited: ' . $s);
    $e((int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'shop_change' AND subject LIKE '%Domain%'") > 0, 'No alert for the domain change');

    $t->set('notifyShopChanges', false);
    $before = $alerts();
    [$s] = $t->request('/api/shipping-method/' . $sm['id'], ['active' => (bool) $sm['active']], $token, 'PATCH');
    $e($s === 204 && $alerts() === $before, 'Shop change mailed although the notification type is off');
    $t->set('notifyShopChanges', true);

    $t->license(array_values(array_diff(Feature::ALL, [Feature::ACTIVITY_LOG])));
    $before = $count('shop.shipping_method_changed');
    [$s] = $t->request('/api/shipping-method/' . $sm['id'], ['active' => !$sm['active']], $token, 'PATCH');
    $e($s === 204 && $count('shop.shipping_method_changed') === $before, 'Shop change recorded without the activity_log feature');
    $t->license();
}, 'Shop-critical change alert checks passed (rolled back)');
