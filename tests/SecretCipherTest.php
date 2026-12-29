<?php declare(strict_types=1);

require dirname(__DIR__) . '/src/Authentication/TwoFactor/SecretCipher.php';

use Solu1Guard25\Authentication\TwoFactor\SecretCipher;

$secret = 'shop-app-secret';
$cipher = new SecretCipher($secret);
assert($cipher->isConfigured());
$encrypted = $cipher->encrypt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
assert(!str_contains($encrypted, 'GEZDGNBVGY3TQOJQ'));
assert($cipher->decrypt($encrypted) === 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
assert((new SecretCipher($secret))->decrypt($encrypted) === 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
assert($cipher->encrypt('same') !== $cipher->encrypt('same'), 'nonce must be random');
assert($cipher->hashRecoveryCode('ABCD-EFGH') === $cipher->hashRecoveryCode('abcd efgh'));
assert(strlen($cipher->hashRecoveryCode('ABCD-EFGH')) === 64);
assert((new SecretCipher($secret))->hashRecoveryCode('ABCD-EFGH') === $cipher->hashRecoveryCode('ABCD-EFGH'));
assert((new SecretCipher('other-app-secret'))->hashRecoveryCode('ABCD-EFGH') !== $cipher->hashRecoveryCode('ABCD-EFGH'));
assert(hash_hmac('sha256', 'ABCDEFGH', $secret) !== $cipher->hashRecoveryCode('ABCD-EFGH'));

try {
    $raw = base64_decode($encrypted, true);
    $raw[25] = chr(ord($raw[25]) ^ 1);
    $cipher->decrypt(base64_encode($raw));
    throw new RuntimeException('Tampering accepted');
} catch (RuntimeException $e) {
    assert($e->getMessage() === 'Invalid encrypted secret');
}
try {
    (new SecretCipher('other-app-secret'))->decrypt($encrypted);
    throw new RuntimeException('Wrong key accepted');
} catch (RuntimeException $e) {
    assert($e->getMessage() === 'Invalid encrypted secret');
}
foreach (['', '   '] as $bad) {
    $broken = new SecretCipher($bad);
    assert(!$broken->isConfigured());
    try {
        $broken->encrypt('x');
        throw new LogicException('Encrypted without a key');
    } catch (RuntimeException) {
    }
}

echo "SecretCipher checks passed\n";
