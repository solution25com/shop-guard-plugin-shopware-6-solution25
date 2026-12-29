<?php declare(strict_types=1);

use Doctrine\DBAL\DriverManager;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\Kernel;
use Solu1Guard25\Authentication\LoginAttemptStore;
use Solu1Guard25\Authentication\TwoFactor\{TwoFactorStore, SecretCipher, Totp, RecoveryCodes};
use Symfony\Component\Dotenv\Dotenv;

$root = dirname(__DIR__, 4);
$loader = require $root . '/vendor/autoload.php';
$loader->addPsr4('Solu1Guard25\\', dirname(__DIR__) . '/src/');
(new Dotenv())->bootEnv($root . '/.env');
if (!extension_loaded('pcntl')) throw new RuntimeException('pcntl required');
$db = Kernel::getConnection();
$params = $db->getParams();
$id = Uuid::randomHex();
$ip = 'parallel:' . substr($id, 0, 30);
$key = base64_encode(random_bytes(32));
$fixture = $db->fetchAssociative('SELECT * FROM user LIMIT 1');
if (!$fixture) throw new RuntimeException('User fixture required');
$fixture['id'] = Uuid::fromHexToBytes($id);
$fixture['username'] = 'parallel-' . $id;
$fixture['email'] = $id . '@example.invalid';
$fixture['password'] = password_hash(bin2hex(random_bytes(32)), PASSWORD_BCRYPT);
$fixture['active'] = 0;
$db->insert('user', $fixture);
$run = static function (callable $worker) use ($params): array {
    $children = [];
    for ($i = 0; $i < 8; ++$i) {
        $pid = pcntl_fork();
        if ($pid === -1) throw new RuntimeException('fork failed');
        if ($pid === 0) {
            try { exit($worker(DriverManager::getConnection($params))); }
            catch (Throwable $e) { fwrite(STDERR, get_class($e) . " in parallel worker\n"); exit(9); }
        }
        $children[] = $pid;
    }
    $results = [];
    foreach ($children as $pid) {
        pcntl_waitpid($pid, $status);
        $results[] = pcntl_wifexited($status) ? pcntl_wexitstatus($status) : 9;
    }
    if (in_array(9, $results, true)) throw new RuntimeException('Parallel worker failed');
    return $results;
};
try {
    $db->close();
    $run(static function ($connection) use ($ip): int {
        (new LoginAttemptStore($connection))->fail($ip, 100, 30, new DateTimeImmutable('now', new DateTimeZone('UTC')));
        return 0;
    });
    $db = DriverManager::getConnection($params);
    if ((int) $db->fetchOne('SELECT failures FROM s25_guard25_login_attempt WHERE ip = :ip', ['ip' => $ip]) !== 8) throw new RuntimeException('Parallel failures were lost');
    $store = new TwoFactorStore($db, new SecretCipher($key), new Totp(), new RecoveryCodes());
    $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
    $enrollment = $store->beginEnrollment($id, 'concurrency-test', $now);
    $codes = $store->confirmEnrollment($id, (new Totp())->code($enrollment['secret'], $now->getTimestamp()), $now);
    $db->close();
    $results = $run(static function ($connection) use ($id, $key, $codes): int {
        $store = new TwoFactorStore($connection, new SecretCipher($key), new Totp(), new RecoveryCodes());
        return $store->consumeRecoveryCode($id, $codes[0]) ? 0 : 2;
    });
    if (count(array_filter($results, static fn ($status) => $status === 0)) !== 1) throw new RuntimeException('Recovery code accepted more or fewer than once');
    // The same TOTP code (one challenge) submitted by 8 workers at once is accepted exactly once.
    $next = (new Totp())->code($enrollment['secret'], $now->getTimestamp() + 30);
    $results = $run(static function ($connection) use ($id, $key, $next, $now): int {
        $store = new TwoFactorStore($connection, new SecretCipher($key), new Totp(), new RecoveryCodes());
        return $store->verifyCode($id, $next, $now->modify('+30 seconds')) ? 0 : 2;
    });
    if (count(array_filter($results, static fn ($status) => $status === 0)) !== 1) throw new RuntimeException('TOTP code accepted more or fewer than once in parallel');
    echo "Parallel failure counting, recovery-code and TOTP challenge consumption passed\n";
} finally {
    $db = DriverManager::getConnection($params);
    $db->delete('s25_guard25_login_attempt', ['ip' => $ip]);
    $db->delete('user', ['id' => Uuid::fromHexToBytes($id)]);
}
