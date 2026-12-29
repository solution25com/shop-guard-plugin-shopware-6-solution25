<?php declare(strict_types=1);

require dirname(__DIR__, 4) . '/vendor/autoload.php';
require dirname(__DIR__) . '/src/Authentication/TwoFactor/Totp.php';

use Solu1Guard25\Authentication\TwoFactor\Totp;

$totp = new Totp();
$secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // RFC 6238 shared secret.
assert($totp->code($secret, 59, 8) === '94287082');
assert($totp->code($secret, 59, 6) === '287082');
assert($totp->matchStep($secret, '287082', 59, -1) === 1);
assert($totp->matchStep($secret, '287082', 89, -1) === 1);
assert($totp->matchStep($secret, '287082', 59, 1) === null);
assert($totp->matchStep($secret, '287082', 121, -1) === null);
assert($totp->matchStep($secret, '28708', 59, -1) === null);
assert($totp->matchStep($secret, 'abcdef', 59, -1) === null);
assert(strlen($totp->generateSecret()) === 32);

echo "TOTP checks passed\n";
