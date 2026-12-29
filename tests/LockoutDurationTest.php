<?php declare(strict_types=1);

require dirname(__DIR__, 4) . '/vendor/autoload.php';
require dirname(__DIR__) . '/src/Authentication/LockoutDuration.php';
require dirname(__DIR__) . '/src/Authentication/LoginAttemptStore.php';

use Solu1Guard25\Authentication\LockoutDuration;

assert(LockoutDuration::minutes(3, 3, 30) === 30);
assert(LockoutDuration::minutes(4, 3, 30) === 60);
assert(LockoutDuration::minutes(5, 3, 30) === 90);
assert(LockoutDuration::minutes(2, 3, 30) === 0);

use Solu1Guard25\Authentication\LoginAttemptStore;

// Lock keys: IPv4 per address, IPv6 per /64, IPv4-mapped IPv6 folded to IPv4.
assert(LoginAttemptStore::keyFor('192.0.2.7') === '192.0.2.7');
assert(LoginAttemptStore::keyFor('2001:db8:1:2:aaaa::1') === '2001:db8:1:2::/64');
assert(LoginAttemptStore::keyFor('2001:DB8:1:2:FFFF::9') === '2001:db8:1:2::/64');
assert(LoginAttemptStore::keyFor('::ffff:192.0.2.7') === '192.0.2.7');
assert(LoginAttemptStore::keyFor('2001:db8:1:3::1') !== LoginAttemptStore::keyFor('2001:db8:1:2::1'));
assert(LoginAttemptStore::normalizeKey('2001:db8:1:2::/64') === '2001:db8:1:2::/64');
assert(LoginAttemptStore::normalizeKey('2001:db8:1:2::5') === '2001:db8:1:2::/64');
assert(LoginAttemptStore::normalizeKey('2001:db8:1:2::5/64') === null);
assert(LoginAttemptStore::normalizeKey('192.0.2.0/64') === null);
assert(LoginAttemptStore::normalizeKey("'; DROP TABLE x") === null);

echo "LockoutDuration and lock key checks passed\n";
