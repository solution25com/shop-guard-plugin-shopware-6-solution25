<?php declare(strict_types=1);

/*
 * Notification Center: recipients, alert generation from real Admin API writes,
 * duplicate suppression, severity threshold, transient failures and retries.
 */

require __DIR__ . '/KernelTestHelper.php';

use Psr\Log\NullLogger;
use Shopware\Core\Content\Mail\Service\AbstractMailSender;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Notification\Alert;
use Solu1Guard25\Notification\NotificationDispatcher;
use Solu1Guard25\Notification\NotificationService;
use Solu1Guard25\Notification\NotificationSettings;
use Solu1Guard25\Notification\RecipientResolver;
use Symfony\Component\Mime\Email;

$t = new KernelTestHelper();
require __DIR__ . '/StubMailSender.php';
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    foreach (['twoFactorMode' => 'disabled', 'sensitiveActions' => false, 'notificationsEnabled' => true, 'notifyAdminChanges' => true,
        'notifyPluginInstall' => true, 'notificationMinSeverity' => 'low', 'notificationRecipients' => "Security@Example.invalid\nsecurity@example.invalid"] as $k => $v) {
        $t->set($k, $v);
    }
    $t->config->set('core.mailerSettings.disableDelivery', false);

    $admin = $t->createUser(true);
    $inactive = $t->createUser(true);
    $staff = $t->createUser(false);
    $db->update('user', ['active' => 0], ['id' => Uuid::fromHexToBytes($inactive['id'])]);
    $adminEmail = strtolower($admin['username'] . '@example.invalid');

    $settings = new NotificationSettings($t->config);
    $resolver = new RecipientResolver($db, $settings);
    $recipients = $resolver->resolve();
    $e(in_array($adminEmail, $recipients, true), 'Active administrator not a recipient');
    $e(in_array('security@example.invalid', $recipients, true), 'Extra recipient missing');
    $e(count(array_keys($recipients, 'security@example.invalid', true)) === 1, 'Recipients not deduplicated');
    $e(!in_array(strtolower($inactive['username'] . '@example.invalid'), $recipients, true), 'Inactive administrator received alerts');
    $e(!in_array(strtolower($staff['username'] . '@example.invalid'), $recipients, true), 'Non-administrator received alerts');
    $e(NotificationSettings::parseRecipients("not-an-email\n a@b.invalid ") === ['a@b.invalid'], 'Invalid address accepted by parser');
    try {
        $t->set('notificationRecipients', "ok@example.invalid\nnot-an-email");
        throw new LogicException('Invalid recipient saved');
    } catch (Symfony\Component\HttpKernel\Exception\BadRequestHttpException) {
    }

    [, $auth] = $t->login($admin['username'], $admin['password']);
    [, $verified] = $t->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'user-verified', 'username' => $admin['username'], 'password' => $admin['password']]);
    $newId = Uuid::randomHex();
    [$s] = $t->request('/api/user', ['id' => $newId, 'username' => 's25-test-new-' . $newId, 'email' => 's25-new-' . $newId . '@example.invalid',
        'firstName' => 'New', 'lastName' => 'Admin', 'password' => bin2hex(random_bytes(12)) . 'Aa1!', 'localeId' => $db->fetchOne('SELECT LOWER(HEX(locale_id)) FROM user LIMIT 1'), 'admin' => true], $verified['access_token']);
    $e($s === 204, 'Admin user creation via API failed: ' . $s);
    $created = (int) $db->fetchOne("SELECT id FROM s25_guard25_audit WHERE event = 'admin.user_created' ORDER BY id DESC LIMIT 1");
    $auditId = (int) $db->fetchOne("SELECT id FROM s25_guard25_audit WHERE event = 'admin.user_promoted' AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.user_id')) = :u ORDER BY id DESC LIMIT 1", ['u' => $newId]);
    $e($created > 0 && $auditId > $created, 'Creation and promotion not both audited');
    $e((int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_audit WHERE event = 'admin.user_promoted' AND JSON_UNQUOTE(JSON_EXTRACT(context, '$.user_id')) = :u", ['u' => $newId]) === 1, 'Promotion audited more than once');
    $recipients = $resolver->resolve(); // the new administrator is a recipient now too
    $e(in_array('s25-new-' . $newId . '@example.invalid', $recipients, true), 'New administrator not added to recipients');
    $rows = $db->fetchAllAssociative("SELECT recipient, channel, severity, subject, body_text, body_html FROM s25_guard25_notification WHERE audit_id = :a ORDER BY channel = 'cloud' DESC, id", ['a' => $auditId]);
    $e(count($rows) === 2 && $rows[0]['channel'] === NotificationService::CHANNEL_CLOUD && $rows[0]['recipient'] === NotificationService::CLOUD_RECIPIENT
        && $rows[1]['channel'] === NotificationService::CHANNEL_MAIL && $rows[1]['recipient'] === 's25-new-' . $newId . '@example.invalid',
        'Expected one cloud row for administrators plus one local owner mail, got ' . json_encode(array_map(static fn (array $r): array => [$r['channel'], $r['recipient']], $rows)));
    $e($rows[0]['severity'] === 'critical' && str_contains($rows[0]['subject'], 'User Promoted to Administrator'), 'Wrong alert content: ' . $rows[0]['severity'] . ' ' . $rows[0]['subject']);
    $e(str_contains($rows[0]['body_text'], 'Performed By: ' . $adminEmail) && str_contains($rows[0]['body_text'], 'Source: Administration'), 'Actor/source missing in mail');
    $e(!str_contains($rows[0]['body_text'] . $rows[0]['body_html'], 'password'), 'Password-related data in mail');

    $service = new NotificationService($db, $settings, $resolver, $t->config, 'test');
    $alert = new Alert('admin_change', 'medium', 'Dup <script>', 'Dup', ['Value' => '<img src=x onerror=alert(1)>'], 'Check.', 'dup-test-' . Uuid::randomHex());
    $first = $service->notify($alert);
    $e($first === count($recipients) && $service->notify($alert) === 0, 'Duplicate alert queued twice');
    $html = (string) $db->fetchOne("SELECT body_html FROM s25_guard25_notification WHERE subject LIKE '%Dup%' LIMIT 1");
    $e(!str_contains($html, '<img src=x') && str_contains($html, '&lt;img'), 'HTML not escaped');
    $t->set('notifyPluginLifecycle', false);
    $e($service->notify(new Alert('plugin_lifecycle', 'medium', 'Off', 'Off', [], 'x', 'off-' . Uuid::randomHex())) === 0, 'Disabled alert type queued');
    $t->set('notificationMinSeverity', 'high');
    $e($service->notify(new Alert('admin_change', 'medium', 'Low', 'Low', [], 'x', 'low-' . Uuid::randomHex())) === 0, 'Below-threshold alert queued');
    $t->set('notificationMinSeverity', 'low');
    $t->set('notificationsEnabled', false);
    $e($service->notify(new Alert('plugin_install', 'medium', 'Master', 'Master', [], 'x', 'master-' . Uuid::randomHex())) === 0, 'Master switch ignored');
    $t->set('notificationsEnabled', true);

    $before = (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'config_change'");
    $t->set('notifyConfigChanges', false);
    $t->set('notificationsEnabled', false);
    $after = (int) $db->fetchOne("SELECT COUNT(*) FROM s25_guard25_notification WHERE type = 'config_change'");
    $e($after - $before === 2, 'Self-silencing setting changes were not alerted through the cloud: ' . ($after - $before));
    $t->set('notificationsEnabled', true);
    $t->set('notifyConfigChanges', true);

    $db->executeStatement("UPDATE s25_guard25_notification SET status = 'sent' WHERE status = 'pending'"); // isolate
    $service->notify(new Alert('admin_change', 'high', 'Retry', 'Retry', [], 'x', 'retry-' . Uuid::randomHex()));
    $mailer = new StubMailSender();
    $mailer->failuresLeft = count($recipients);
    $dispatcher = new NotificationDispatcher($db, $mailer, $t->config, new NullLogger());
    $r1 = $dispatcher->deliverDue(100);
    $e($r1['retry'] === count($recipients) && $r1['sent'] === 0, 'Transient failure not scheduled for retry: ' . json_encode($r1));
    $row = $db->fetchAssociative("SELECT attempts, status, next_attempt_at > UTC_TIMESTAMP(3) AS later, last_error FROM s25_guard25_notification WHERE subject LIKE '%Retry%' LIMIT 1");
    $e($row['status'] === 'pending' && (int) $row['attempts'] === 1 && (int) $row['later'] === 1 && str_contains((string) $row['last_error'], 'temporarily'), 'Retry state wrong');
    $e($dispatcher->deliverDue(100)['sent'] === 0, 'Retried before backoff elapsed');
    $db->executeStatement("UPDATE s25_guard25_notification SET next_attempt_at = UTC_TIMESTAMP(3) WHERE subject LIKE '%Retry%'");
    $r2 = $dispatcher->deliverDue(100);
    $e($r2['sent'] === count($recipients) && count($mailer->sent) === count($recipients), 'Retry did not deliver: ' . json_encode($r2));
    $e($mailer->sent[0]->getTo()[0]->getAddress() !== '' && count($mailer->sent[0]->getTo()) === 1, 'Recipients leaked into one mail');
    $e($dispatcher->deliverDue(100)['sent'] === 0, 'Delivered twice');

    $service->notify(new Alert('admin_change', 'high', 'Broken', 'Broken', [], 'x', 'broken-' . Uuid::randomHex()));
    $db->executeStatement("UPDATE s25_guard25_notification SET attempts = :a WHERE subject LIKE '%Broken%'", ['a' => NotificationDispatcher::MAX_ATTEMPTS - 1]);
    $mailer->failuresLeft = 1000;
    $r3 = $dispatcher->deliverDue(100);
    $e($r3['failed'] === count($recipients), 'Persistent failure not marked failed: ' . json_encode($r3));

    $t->config->set('core.staging', true);
    $service->notify(new Alert('admin_change', 'high', 'Staging', 'Staging', [], 'x', 'staging-' . Uuid::randomHex()));
    $e((new NotificationDispatcher($db, $mailer, $t->config, new NullLogger(), true))->deliverDue(100)['suppressed'] === count($recipients), 'Staging-mode suppression reported as sent');
    $t->config->set('core.staging', false);

    $t->config->set('core.mailerSettings.disableDelivery', true);
    $service->notify(new Alert('admin_change', 'high', 'Suppressed', 'Suppressed', [], 'x', 'supp-' . Uuid::randomHex()));
    $e($dispatcher->deliverDue(100)['suppressed'] === count($recipients), 'Disabled delivery not reported as suppressed');
}, 'Notification Center checks passed (rolled back)');
