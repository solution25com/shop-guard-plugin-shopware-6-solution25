<?php declare(strict_types=1);

// Local manual/browser QA fixture. Never run against a production database.
use Shopware\Core\Kernel;
use Shopware\Core\Framework\Uuid\Uuid;
use Symfony\Component\Dotenv\Dotenv;

$root = dirname(__DIR__, 4);
$loader = require $root . '/vendor/autoload.php';
$loader->addPsr4('Solu1Guard25\\', dirname(__DIR__) . '/src/');
(new Dotenv())->bootEnv($root . '/.env');
$db = Kernel::getConnection();
$file = sys_get_temp_dir() . '/s25-guard25-browser-fixture.json';
if (($argv[1] ?? '') === 'recovery-code') {
    $fixture = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $username = $db->fetchOne('SELECT username FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($fixture['id'])]);
    if (!is_string($username) || !str_starts_with($username, 's25-browser-')) throw new RuntimeException('Not a browser fixture');
    $store = new \Solu1Guard25\Authentication\TwoFactor\TwoFactorStore($db,
        new \Solu1Guard25\Authentication\TwoFactor\SecretCipher(),
        new \Solu1Guard25\Authentication\TwoFactor\Totp(),
        new \Solu1Guard25\Authentication\TwoFactor\RecoveryCodes());
    echo $store->regenerateRecoveryCodes($fixture['id'])[0] . "\n";
    exit;
}
if (($argv[1] ?? '') === 'reset-factor') {
    $fixture = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $id = Uuid::fromHexToBytes($fixture['id']);
    $db->transactional(static function ($connection) use ($id): void {
        foreach (['s25_guard25_recovery_code', 's25_guard25_verified_token', 's25_guard25_2fa'] as $table) $connection->delete($table, ['user_id' => $id]);
    });
    echo "Disposable browser fixture factor reset\n";
    exit;
}
if (($argv[1] ?? '') === 'enable-policy') {
    $fixture = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $kernel = \Shopware\Core\Framework\Adapter\Kernel\KernelFactory::create('prod', false, require $root . '/vendor/autoload.php', connection: $db);
    $kernel->boot();
    $config = $kernel->getContainer()->get(\Shopware\Core\System\SystemConfig\SystemConfigService::class);
    $fixture['oldMode'] = $config->get('Solu1Guard25.config.twoFactorMode');
    file_put_contents($file, json_encode($fixture, JSON_THROW_ON_ERROR));
    $config->set('Solu1Guard25.config.twoFactorMode', 'optional');
    echo "Temporary optional policy enabled\n";
    exit;
}
if (($argv[1] ?? '') === 'cleanup') {
    $fixture = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    if (array_key_exists('oldMode', $fixture)) {
        $kernel = \Shopware\Core\Framework\Adapter\Kernel\KernelFactory::create('prod', false, require $root . '/vendor/autoload.php', connection: $db);
        $kernel->boot();
        $kernel->getContainer()->get(\Shopware\Core\System\SystemConfig\SystemConfigService::class)->set('Solu1Guard25.config.twoFactorMode', $fixture['oldMode']);
    }
    $db->delete('user', ['id' => Uuid::fromHexToBytes($fixture['id'])]);
    unlink($file);
    echo "Browser fixture removed\n";
    exit;
}
if (is_file($file)) throw new RuntimeException('Clean up the existing browser fixture first');
$row = $db->fetchAssociative('SELECT * FROM user LIMIT 1');
if (!$row) throw new RuntimeException('User fixture required');
$id = Uuid::randomHex();
$username = 's25-browser-' . $id;
$password = bin2hex(random_bytes(20));
$row['id'] = Uuid::fromHexToBytes($id);
$row['username'] = $username;
$row['email'] = $id . '@example.invalid';
$row['password'] = password_hash($password, PASSWORD_BCRYPT);
$row['active'] = 1;
$row['admin'] = 1;
$db->insert('user', $row);
$fixture = ['id' => $id, 'username' => $username, 'password' => $password];
file_put_contents($file, json_encode($fixture, JSON_THROW_ON_ERROR));
chmod($file, 0600);
echo json_encode($fixture, JSON_THROW_ON_ERROR) . "\n";
