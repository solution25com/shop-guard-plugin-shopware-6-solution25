<?php declare(strict_types=1);

require dirname(__DIR__, 4) . '/vendor/autoload.php';
require dirname(__DIR__) . '/src/Authentication/PersonalCredentialPolicy.php';

use Solu1Guard25\Authentication\PersonalCredentialPolicy;

assert(PersonalCredentialPolicy::isPersonalClient('SWUA1234'));
assert(!PersonalCredentialPolicy::isPersonalClient('SWIA1234'));
assert(!PersonalCredentialPolicy::isPersonalClient('administration'));
assert(!PersonalCredentialPolicy::isPersonalClient('invalid'));

echo "PersonalCredentialPolicy checks passed\n";
