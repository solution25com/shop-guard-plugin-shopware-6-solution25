<?php declare(strict_types=1);

require __DIR__ . '/KernelTestHelper.php';

use Psr\Log\NullLogger;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Audit\SecurityLogger;
use Solu1Guard25\Retention\CleanupSecurityDataTaskHandler;

$t = new KernelTestHelper();
$t->run(static function (KernelTestHelper $t): void {
    $e = KernelTestHelper::expect(...);
    $t->set('ipRetentionDays', 30);
    $t->set('auditRetentionDays', 90);
    $user = $t->createUser(false);
    $uid = Uuid::fromHexToBytes($user['id']);
    $db = $t->db;
    $db->executeStatement("INSERT INTO s25_guard25_login_attempt (ip, failures, last_attempt_at, locked_until) VALUES
        ('qa-old-inactive', 1, UTC_TIMESTAMP(3) - INTERVAL 31 DAY, NULL),
        ('qa-old-expired-lock', 3, UTC_TIMESTAMP(3) - INTERVAL 31 DAY, UTC_TIMESTAMP(3) - INTERVAL 30 DAY),
        ('qa-old-active-lock', 9, UTC_TIMESTAMP(3) - INTERVAL 31 DAY, UTC_TIMESTAMP(3) + INTERVAL 1 HOUR),
        ('qa-recent', 1, UTC_TIMESTAMP(3) - INTERVAL 2 DAY, NULL)");
    $db->executeStatement("INSERT INTO s25_guard25_audit (event, occurred_at, context) VALUES ('qa.old', UTC_TIMESTAMP(3) - INTERVAL 91 DAY, '{}'), ('qa.recent', UTC_TIMESTAMP(3) - INTERVAL 1 DAY, '{}')");
    $db->executeStatement('INSERT INTO s25_guard25_verified_token (token_hash, user_id, expires_at, verified_at) VALUES (:a, :u, UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE, UTC_TIMESTAMP(3)), (:b, :u, UTC_TIMESTAMP(3) + INTERVAL 1 HOUR, UTC_TIMESTAMP(3))',
        ['a' => random_bytes(32), 'b' => random_bytes(32), 'u' => $uid]);
    $db->executeStatement('INSERT INTO s25_guard25_verified_session (refresh_hash, user_id, verified_at, expires_at) VALUES (:a, :u, UTC_TIMESTAMP(3), UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE)', ['a' => random_bytes(32), 'u' => $uid]);
    $db->executeStatement('INSERT INTO s25_guard25_2fa (user_id, pending_secret, pending_expires_at, enabled, updated_at) VALUES (:u, :s, UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE, 0, UTC_TIMESTAMP(3))', ['u' => $uid, 's' => 'encrypted']);
    $productCount = (int) $db->fetchOne('SELECT COUNT(*) FROM product');

    $handler = new CleanupSecurityDataTaskHandler(
        $t->kernel->getContainer()->get('scheduled_task.repository'), new NullLogger(), $db, $t->config, new SecurityLogger($db, new NullLogger())
    );
    $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
    $first = $handler->cleanup($now);
    $ips = $db->fetchFirstColumn("SELECT ip FROM s25_guard25_login_attempt WHERE ip LIKE 'qa-%' ORDER BY ip");
    $e($ips === ['qa-old-active-lock', 'qa-recent'], 'Unexpected IP rows after cleanup: ' . implode(',', $ips));
    $e($db->fetchFirstColumn("SELECT event FROM s25_guard25_audit WHERE event LIKE 'qa.%'") === ['qa.recent'], 'Audit retention wrong');
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_verified_token WHERE user_id = :u', ['u' => $uid]) === 1, 'Token retention wrong');
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM s25_guard25_verified_session WHERE user_id = :u', ['u' => $uid]) === 0, 'Expired session kept');
    $e($db->fetchOne('SELECT pending_secret FROM s25_guard25_2fa WHERE user_id = :u', ['u' => $uid]) === null, 'Expired pending secret kept');
    $e($t->auditCount('admin_login.ip_lock_expired_removed') === 1, 'Expired lock removal not audited');
    $e((int) $db->fetchOne('SELECT COUNT(*) FROM product') === $productCount, 'Unrelated data touched');

    // Idempotent: a second run removes nothing more.
    $second = $handler->cleanup($now);
    $e(array_sum($second) === 0, 'Second cleanup run deleted rows: ' . json_encode($second));
    $e($first['inactive_ips'] >= 1 && $first['expired_locks'] >= 1, 'Counts not reported');
}, 'Retention checks passed (rolled back)');
