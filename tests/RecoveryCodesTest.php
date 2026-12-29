<?php declare(strict_types=1);

require dirname(__DIR__) . '/src/Authentication/TwoFactor/RecoveryCodes.php';

use Solu1Guard25\Authentication\TwoFactor\RecoveryCodes;

$codes = (new RecoveryCodes())->generate();
assert(count($codes) === 10);
assert(count(array_unique($codes)) === 10);
foreach ($codes as $code) {
    assert((bool) preg_match('/^[0-9A-F]{5}(?:-[0-9A-F]{5}){3}$/D', $code));
}

echo "RecoveryCodes checks passed\n";
