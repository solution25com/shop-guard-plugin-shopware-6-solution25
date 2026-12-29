<?php declare(strict_types=1);

use Shopware\Core\Kernel;
use Symfony\Component\Dotenv\Dotenv;
use Solu1Guard25\Authentication\TwoFactor\{TwoFactorStore, SecretCipher, Totp, RecoveryCodes};

$root = dirname(__DIR__, 4);
$loader = require $root . '/vendor/autoload.php';
$loader->addPsr4('Solu1Guard25\\', dirname(__DIR__) . '/src/');
(new Dotenv())->bootEnv($root . '/.env');
$db = Kernel::getConnection();
$template = $db->fetchAssociative('SELECT * FROM user LIMIT 1');
if (!$template) {
    throw new RuntimeException('A template Administration user is required');
}
$db->beginTransaction();
try {
    // Disposable user: never operate on a real account, even inside a rolled-back transaction.
    $user = \Shopware\Core\Framework\Uuid\Uuid::randomHex();
    $template['id'] = \Shopware\Core\Framework\Uuid\Uuid::fromHexToBytes($user);
    $template['username'] = 's25-test-' . $user;
    $template['email'] = $template['username'] . '@example.invalid';
    $template['active'] = 0;
    $db->insert('user', $template);
    $store = new TwoFactorStore($db, new SecretCipher(base64_encode(random_bytes(32))), new Totp(), new RecoveryCodes());

    // Grace deadline: fixed on first call, never extended, no write afterwards.
    $t0 = new DateTimeImmutable('now', new DateTimeZone('UTC'));
    assert($store->isWithinGracePeriod($user, 7, $t0));
    $deadline = $store->graceDeadline($user);
    assert($store->isWithinGracePeriod($user, 30, $t0->modify('+1 day')));
    assert($store->graceDeadline($user) === $deadline, 'grace deadline was extended');
    assert(!$store->isWithinGracePeriod($user, 30, $t0->modify('+8 days')));
    // A reset/disable never opens a new grace window (review finding).
    $store->disable($user);
    assert(!$store->isWithinGracePeriod($user, 30, new DateTimeImmutable('now', new DateTimeZone('UTC'))), 'reset re-opened a grace window');
    $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
    $enrollment = $store->beginEnrollment($user, 'persistence-test', $now);
    assert(!$store->isEnabled($user));
    assert($store->confirmEnrollment($user, 'invalid', $now) === null);
    $codes = $store->confirmEnrollment($user, (new Totp())->code($enrollment['secret'], $now->getTimestamp()), $now);
    assert(is_array($codes) && count($codes) === 10);
    assert($store->isEnabled($user));
    assert($store->confirmEnrollment($user, 'invalid', $now) === null);
    assert(!$store->verifyCode($user, (new Totp())->code($enrollment['secret'], $now->getTimestamp()), $now));
    assert($store->consumeRecoveryCode($user, $codes[0]));
    assert(!$store->consumeRecoveryCode($user, $codes[0]));
    $store->rememberVerifiedToken('test-token', $user, $now);
    assert($store->isTokenVerified('test-token', $user, $now));
    assert(!$store->isTokenVerified('different-token', $user, $now));
    // Token trust outlives Shopware's 10-minute JWT, but is capped at one hour.
    assert($store->isTokenVerified('test-token', $user, $now->modify('+11 minutes')));
    assert(!$store->isTokenVerified('test-token', $user, $now->modify('+61 minutes')));
    // Recency for sensitive actions is checked separately.
    assert($store->isTokenVerified('test-token', $user, $now->modify('+4 minutes'), 300));
    assert(!$store->isTokenVerified('test-token', $user, $now->modify('+6 minutes'), 300));
    // Sessions follow refresh-token rotation and keep the original verification time.
    $store->rememberVerifiedToken('access-1', $user, $now, 'refresh-1', 3600);
    assert($store->rotateSession('refresh-1', 'refresh-2', 'access-2', $now->modify('+9 minutes')));
    assert($store->isTokenVerified('access-2', $user, $now->modify('+9 minutes')));
    assert(!$store->isTokenVerified('access-2', $user, $now->modify('+9 minutes'), 300));
    assert(!$store->rotateSession('refresh-1', 'refresh-3', 'access-3', $now->modify('+10 minutes')), 'rotated-away refresh token reused');
    assert(!$store->rotateSession('refresh-2', 'refresh-4', 'access-4', $now->modify('+61 minutes')), 'expired session rotated');
    assert(!$store->isTokenVerified('access-4', $user, $now->modify('+61 minutes')));
    $replacement = $store->regenerateRecoveryCodes($user);
    assert(!$store->consumeRecoveryCode($user, $codes[1]));
    assert($store->consumeRecoveryCode($user, $replacement[0]));
    $store->disable($user);
    assert(!$store->isTokenVerified('test-token', $user, $now));
    echo "Two-factor persistence checks passed (rolled back)\n";
} finally {
    $db->rollBack();
}
