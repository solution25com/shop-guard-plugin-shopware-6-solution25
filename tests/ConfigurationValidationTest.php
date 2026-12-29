<?php declare(strict_types=1);

use Shopware\Core\Framework\Adapter\Kernel\KernelFactory;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\Kernel;
use Shopware\Core\PlatformRequest;
use Shopware\Core\System\SystemConfig\Event\BeforeSystemConfigMultipleChangedEvent;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Authentication\TwoFactor\SecretCipher;
use Solu1Guard25\Configuration\ValidateSecurityConfiguration;
use Solu1Guard25\Network\TrustedNetworkMatcher;
use Symfony\Component\Dotenv\Dotenv;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;

$root = dirname(__DIR__, 4);
$loader = require $root . '/vendor/autoload.php';
$loader->addPsr4('Solu1Guard25\\', dirname(__DIR__) . '/src/');
(new Dotenv())->bootEnv($root . '/.env');
$kernel = KernelFactory::create('prod', false, $loader, connection: Kernel::getConnection());
$kernel->boot();
$config = $kernel->getContainer()->get(SystemConfigService::class);
$prefix = 'Solu1Guard25.config.';
$event = static fn (array $values) => new BeforeSystemConfigMultipleChangedEvent(array_combine(array_map(static fn ($k) => $prefix . $k, array_keys($values)), $values), null);
$expectThrow = static function (callable $fn, string $class, string $message): void {
    try {
        $fn();
    } catch (Throwable $e) {
        if ($e instanceof $class) return;
        throw $e;
    }
    throw new RuntimeException($message);
};

$requests = new RequestStack();
$schema = new Solu1Guard25\ConfigLock\ConfigSchema(Kernel::getConnection());
$keyed = new ValidateSecurityConfiguration(new TrustedNetworkMatcher(), new SecretCipher(base64_encode(random_bytes(32))), $requests, $config, null, $schema);
$unkeyed = new ValidateSecurityConfiguration(new TrustedNetworkMatcher(), new SecretCipher(''), $requests, $config, null, $schema);

// Valid values pass (no request: CLI/operator context).
$keyed->validate($event(['trustedNetworks' => "192.0.2.0/24\n2001:db8::/32", 'storefrontLoginThreshold' => 3, 'authFailedTotpThreshold' => 3, 'twoFactorMode' => 'required_admins', 'twoFactorSessionHours' => 12]));
foreach ([['authFailedTotpThreshold', 1], ['notificationCooldownMinutes', '30'], ['twoFactorMode', 'unknown'], ['notificationRecipients', 'not-an-email'], ['trustedNetworks', '192.0.2.0/33'], ['storefrontLoginThreshold', 0], ['automaticScans', 'false'], ['twoFactorSessionHours', 500], ['unknownKey', true]] as [$name, $value]) {
    $expectThrow(fn () => $keyed->validate($event([$name => $value])), BadRequestHttpException::class, 'Invalid setting accepted: ' . $name);
}
$expectThrow(fn () => $keyed->validate(new BeforeSystemConfigMultipleChangedEvent([$prefix . 'automaticScans' => true], 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4')), BadRequestHttpException::class, 'Sales-channel override accepted');
// Enforcing 2FA without an encryption key would lock everybody out of enrollment.
$expectThrow(fn () => $unkeyed->validate($event(['twoFactorMode' => 'required'])), BadRequestHttpException::class, '2FA enabled without key');
$unkeyed->validate($event(['twoFactorMode' => 'disabled']));

// Administration requests: only administrators may change values.
$withSource = static function (bool $admin) use ($requests): void {
    while ($requests->pop()) {
    }
    $request = Request::create('/api/_action/system-config/batch', 'POST');
    $source = new AdminApiSource('0190a0a0a0a0a0a0a0a0a0a0a0a0a0a0');
    $source->setIsAdmin($admin);
    $request->attributes->set(PlatformRequest::ATTRIBUTE_CONTEXT_OBJECT, new Context($source));
    $requests->push($request);
};
$current = $config->getBool($prefix . 'automaticScans');
$withSource(false);
$expectThrow(fn () => $keyed->validate($event(['automaticScans' => !$current])), AccessDeniedHttpException::class, 'Non-administrator changed security settings');
$keyed->validate($event(['automaticScans' => $current]));
$withSource(true);
$keyed->validate($event(['automaticScans' => !$current]));
$kernel->shutdown();
echo "Configuration validation checks passed\n";
