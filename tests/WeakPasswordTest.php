<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Doctrine\DBAL\DriverManager;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Password\WeakPasswordAudit;
use Solu1Guard25\Password\WeakPasswordWordlist;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $t->lock()->unlock('kernel test (rolled back)', null);
    $e = KernelTestHelper::expect(...);
    $db = $t->db;
    foreach (['notificationsEnabled' => true, 'notificationMinSeverity' => 'low', 'weakPasswordAuditEnabled' => true,
        'weakPasswordAuditDepth' => 'standard', 'notifyWeakPasswords' => true] as $k => $v) {
        $t->set($k, $v);
    }
    $year = (int) gmdate('Y');

    // --- Candidate list: the audit uses built-in words only ---
    $list = new WeakPasswordWordlist();
    $standard = array_column($list->candidates('standard'), 1, 0);
    foreach (['shopware', 'Shopware123!', 'solution25', 'Solution25#', 'solution25#', 'Solution25!', 'S0lut10n25', 'Adm1n123', 'admin123',
        'Shopware' . $year . '!', 'P@ssw0rd', 'Solution' . ($year - 1), 'Prishtina123', 'sol25'] as $expected) {
        $e(isset($standard[$expected]), 'Candidate missing: ' . $expected);
    }
    $e(($standard['Solution25#'] ?? '') === 'brand' && ($standard['123456'] ?? '') === 'common', 'Categories wrong');
    $e(array_diff(array_unique(array_values($standard)), ['common', 'brand']) === [], 'Audit list contains non-built-in categories');
    $thorough = array_column($list->candidates('thorough'), 0);
    foreach (['Bremen' . $year . '!', 'Bayern1!', 'Kosova#', 'Sommer' . ($year - 1)] as $expected) {
        $e(in_array($expected, $thorough, true), 'Thorough candidate missing: ' . $expected);
    }
    // The password policy may add account and shop words (plain-text check while choosing a password).
    $policyList = array_column($list->candidates('standard', ['mira.keller', 'mira.keller@example.invalid', 'Mira', 'Keller'], ['EuroDrive', 'https://shop.eurodrive.de']), 1, 0);
    $e(($policyList['Mira123!'] ?? '') === 'personal' && ($policyList['EuroDrive!'] ?? '') === 'shop' && !isset($policyList['example']), 'Policy words wrong');
    $counts = array_map(static fn (string $d) => count($list->candidates($d)), WeakPasswordWordlist::DEPTHS);
    $e($counts[0] < $counts[1] && $counts[1] < $counts[2] && $counts[2] <= WeakPasswordWordlist::LIMITS['thorough'], 'Depth sizes wrong: ' . implode('/', $counts));
    $e(count($list->candidates('standard')) === count(array_unique(array_column($list->candidates('standard'), 0))), 'Duplicates in list');

    // No Administration setting can add words (would turn the audit into a password oracle).
    $refusedWords = false;
    try {
        $t->config->set('Solu1Guard25.config.weakPasswordCustomWords', 'Orbitron');
    } catch (Throwable) {
        $refusedWords = true;
    }
    $e($refusedWords, 'Custom audit words can be configured');

    // --- Audit on test users only (cost 4) ---
    /** @var WeakPasswordAudit $audit */
    $audit = $t->kernel->getContainer()->get(WeakPasswordAudit::class);
    $makeUser = static function (bool $admin, string $password, ?string $first = null) use ($t, $db): array {
        $user = $t->createUser($admin);
        $db->update('user', ['password' => password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]), 'first_name' => $first ?? 'Test', 'last_name' => 'Fixture'],
            ['id' => Uuid::fromHexToBytes($user['id'])]);

        return $user;
    };
    $row = static fn (string $id) => $db->fetchAssociative('SELECT status, category, checked, total, detected_at FROM s25_guard25_weak_password WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($id)]) ?: [];

    $brand = $makeUser(true, 'Solution25#');
    $before = $t->auditCount('password.weak_detected');
    $result = $audit->run(0, $brand['id']);
    $e($result['found'] === 1 && $result['complete'], 'Brand password not found');
    $r = $row($brand['id']);
    $e($r['status'] === 'weak' && $r['category'] === 'brand' && $r['detected_at'] !== null, 'Weak status not stored');
    $e($t->auditCount('password.weak_detected') === $before + 1, 'Detection not audited');
    $context = (string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'password.weak_detected' ORDER BY id DESC LIMIT 1");
    $e(!str_contains($context, 'Solution25#') && str_contains($context, 'critical'), 'Audit context leaks the password or has the wrong severity');
    $mail = $db->fetchAssociative("SELECT subject, body_text, body_html FROM s25_guard25_notification WHERE type = 'weak_password' ORDER BY id DESC LIMIT 1");
    $e($mail !== false, 'No weak password alert queued');
    $e(!str_contains(implode(' ', $mail), 'Solution25#'), 'Alert contains the password');

    // Second run does not check the same hash again.
    $again = $audit->run(0, $brand['id']);
    $e($again['checked'] === 0 && $t->auditCount('password.weak_detected') === $before + 1, 'Unchanged weak hash checked or reported again');

    // Account words are not used by the audit (an administrator could otherwise rename a user to test a guess).
    $personal = $makeUser(false, 'Mira123!', 'Mira');
    $audit->run(0, $personal['id'], depth: 'quick');
    $e(($row($personal['id'])['status'] ?? null) === 'ok', 'Audit used account words');
    $city = $makeUser(false, 'Prishtina123');
    $audit->run(0, $city['id']);
    $e(($row($city['id'])['category'] ?? null) === 'brand', 'Built-in city password not found');
    $severity = json_decode((string) $db->fetchOne("SELECT context FROM s25_guard25_audit WHERE event = 'password.weak_detected' ORDER BY id DESC LIMIT 1"), true)['severity'] ?? null;
    $e($severity === 'high', 'Non-admin severity wrong');

    // Strong password: every candidate checked, status ok.
    $strong = $makeUser(false, bin2hex(random_bytes(12)) . 'Zq!');
    $audit->run(0, $strong['id'], depth: 'quick');
    $r = $row($strong['id']);
    $e($r['status'] === 'ok' && (int) $r['checked'] === (int) $r['total'] && (int) $r['total'] > 300, 'Strong password not fully checked');

    // Time budget: stops, keeps progress, continues later.
    $slow = $makeUser(false, bin2hex(random_bytes(12)) . 'Zq!');
    $partial = $audit->run(0.05, $slow['id']);
    $first = (int) ($row($slow['id'])['checked'] ?? 0);
    $e(!$partial['complete'] && $row($slow['id'])['status'] === 'pending' && $first > 0, 'Budget not respected');
    $rest = $audit->run(0, $slow['id']);
    $e($rest['complete'] && $row($slow['id'])['status'] === 'ok' && $rest['checked'] === (int) $row($slow['id'])['total'] - $first, 'Did not resume where it stopped');

    // Password change: reported as replaced, checked again.
    $resolved = $t->auditCount('password.weak_resolved');
    $db->update('user', ['password' => password_hash(bin2hex(random_bytes(12)) . 'Zq!', PASSWORD_BCRYPT, ['cost' => 4])], ['id' => Uuid::fromHexToBytes($brand['id'])]);
    $audit->run(0, $brand['id'], depth: 'quick');
    $e($t->auditCount('password.weak_resolved') === $resolved + 1 && $row($brand['id'])['status'] === 'ok' && $row($brand['id'])['detected_at'] === null, 'Password change not handled');

    // Status API shape and concurrency.
    $status = $audit->status();
    $mine = array_values(array_filter($status['users'], static fn (array $u) => $u['id'] === $city['id']))[0] ?? [];
    $e(($mine['status'] ?? null) === 'weak' && str_contains((string) $mine['categoryText'], 'built-in') && !array_key_exists('password', $mine), 'Status entry wrong');
    $other = DriverManager::getConnection($db->getParams());
    $other->fetchOne("SELECT GET_LOCK('s25_guard25_weak_password_audit', 0)");
    $e($audit->run(0, $strong['id'])['busy'] === true, 'Concurrent run not refused');
    $other->fetchOne("SELECT RELEASE_LOCK('s25_guard25_weak_password_audit')");
    $other->close();

    // Validation of the new settings.
    $refused = false;
    try {
        $t->set('weakPasswordAuditDepth', 'extreme');
    } catch (Throwable) {
        $refused = true;
    }
    $e($refused, 'Invalid depth accepted');
    $t->set('weakPasswordAuditDepth', 'quick');

}, 'WeakPasswordTest OK');
