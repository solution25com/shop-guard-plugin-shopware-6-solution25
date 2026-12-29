<?php declare(strict_types=1);

require dirname(__DIR__, 4) . '/vendor/autoload.php';
require dirname(__DIR__) . '/src/Network/TrustedNetworkMatcher.php';

use Solu1Guard25\Network\TrustedNetworkMatcher;

$matcher = new TrustedNetworkMatcher();

assert($matcher->matches('192.0.2.42', ['192.0.2.0/24']));
assert(!$matcher->matches('192.0.3.42', ['192.0.2.0/24']));
assert($matcher->matches('2001:db8::42', ['2001:db8::/32']));
assert(!$matcher->matches('2001:db9::42', ['2001:db8::/32']));
assert(!$matcher->matches('192.0.2.42', ['bad-network']));
assert(!$matcher->matches(null, ['0.0.0.0/0']));
assert($matcher->isValidEntry('192.0.2.42'));
assert($matcher->isValidEntry('2001:db8::/32'));
assert(!$matcher->isValidEntry('192.0.2.0/33'));
assert(!$matcher->isValidEntry('2001:db8::/129'));
assert(!$matcher->isValidEntry('not-an-address'));
assert($matcher->parseEntries("192.0.2.0/24\n2001:db8::/32\ninvalid") === ['192.0.2.0/24', '2001:db8::/32']);

echo "TrustedNetworkMatcher checks passed\n";
