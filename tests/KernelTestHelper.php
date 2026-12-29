<?php declare(strict_types=1);

use Shopware\Core\Framework\Adapter\Kernel\KernelFactory;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\Kernel;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Dotenv\Dotenv;
use Symfony\Component\HttpFoundation\Request;

final class KernelTestHelper
{
    public \Doctrine\DBAL\Connection $db;
    public SystemConfigService $config;
    public \Symfony\Component\HttpKernel\KernelInterface $kernel;
    public string $licenseSecretKey;
    public array $backendRequests = [];
    public $backend = null;
    private array $savedConfig = [];

    public const LEAKED_PASSWORDS = ['Password123!' => 251682, 'qwerty123456' => 98000];

    public function __construct()
    {
        $root = dirname(__DIR__, 4);
        $loader = require $root . '/vendor/autoload.php';
        $loader->addPsr4('Solu1Guard25\\', dirname(__DIR__) . '/src/');
        (new Dotenv())->bootEnv($root . '/.env');
        $this->licenseSecretKey = self::licenseEnvironment();
        $this->db = Kernel::getConnection();
        $this->kernel = KernelFactory::create('prod', false, $loader, connection: $this->db);
        $this->kernel->boot();
        $this->kernel->getContainer()->set(\Solu1Guard25\License\BackendClient::class, new \Solu1Guard25\License\BackendClient(
            new \Symfony\Component\HttpClient\MockHttpClient(fn (string $method, string $url, array $options) => $this->fakeBackend($url, $options)),
            new \Solu1Guard25\License\LicenseSettings(),
        ));
        $this->config = $this->kernel->getContainer()->get(SystemConfigService::class);
    }

    private function fakeBackend(string $url, array $options): \Symfony\Component\HttpClient\Response\MockResponse
    {
        $path = (string) parse_url($url, PHP_URL_PATH);
        $body = json_decode((string) ($options['body'] ?? '{}'), true);
        $body = is_array($body) ? $body : [];
        $this->backendRequests[] = ['path' => $path, 'body' => $body, 'auth' => implode(' ', array_filter($options['headers'] ?? [], static fn ($h) => str_starts_with((string) $h, 'Authorization')))];
        $reply = ($this->backend !== null ? ($this->backend)($path, $body) : null) ?? $this->defaultBackend($path, $body);

        return new \Symfony\Component\HttpClient\Response\MockResponse($reply[0] === 204 ? '' : (string) json_encode($reply[1]), ['http_code' => $reply[0]]);
    }

    private function defaultBackend(string $path, array $body): array
    {
        if ($path === '/v1/passwords/range' && is_string($body['prefix'] ?? null)) {
            $lines = [];
            foreach (self::LEAKED_PASSWORDS as $password => $count) {
                $hash = strtoupper(sha1($password));
                if (str_starts_with($hash, $body['prefix'])) {
                    $lines[] = substr($hash, 5) . ':' . $count;
                }
            }
            $lines[] = str_repeat('0', 35) . ':0';

            return [200, ['prefix' => $body['prefix'], 'suffixes' => implode("\r\n", $lines)]];
        }
        if ($path === '/v1/rules') {
            return [200, $this->signRules()];
        }

        return [503, ['error' => ['code' => 'unavailable', 'message' => 'Test backend']]];
    }

    public function set(string $name, mixed $value): void
    {
        $key = 'Solu1Guard25.config.' . $name;
        if (!array_key_exists($key, $this->savedConfig)) {
            $this->savedConfig[$key] = $this->config->get($key);
        }
        $this->trusted(fn () => $this->config->set($key, $value));
    }

    public function trusted(callable $callback): mixed
    {
        return $this->lock()->runTrusted($callback);
    }

    public function lock(): \Solu1Guard25\ConfigLock\ConfigLockService
    {
        return $this->kernel->getContainer()->get(\Solu1Guard25\ConfigLock\ConfigLockService::class);
    }

    /** @return array{0:int,1:mixed} */
    public function request(string $path, array $data = [], ?string $token = null, string $method = 'POST', string $ip = '192.0.2.234', array $headers = []): array
    {
        $server = ['REMOTE_ADDR' => $ip, 'HTTP_HOST' => 'localhost', 'CONTENT_TYPE' => 'application/json'];
        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }
        if ($token !== null) {
            $server['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
        }
        $request = Request::create($path, $method, [], [], [], $server, $method === 'GET' ? null : json_encode($data, JSON_THROW_ON_ERROR));
        $response = $this->kernel->handle($request);

        return [$response->getStatusCode(), json_decode((string) $response->getContent(), true)];
    }

    public function login(string $username, string $password, string $ip = '192.0.2.234', array $headers = []): array
    {
        return $this->request('/api/oauth/token', ['grant_type' => 'password', 'client_id' => 'administration', 'scope' => 'write', 'username' => $username, 'password' => $password], ip: $ip, headers: $headers);
    }

    /** @return array{id:string, username:string, password:string} */
    public function createUser(bool $admin, array $privileges = []): array
    {
        $fixture = $this->db->fetchAssociative('SELECT * FROM user LIMIT 1') ?: throw new RuntimeException('Existing user fixture required');
        $id = Uuid::randomHex();
        $password = bin2hex(random_bytes(16));
        $fixture['id'] = Uuid::fromHexToBytes($id);
        $fixture['username'] = 's25-test-' . $id;
        $fixture['email'] = $fixture['username'] . '@example.invalid';
        $fixture['password'] = password_hash($password, PASSWORD_BCRYPT);
        $fixture['active'] = 1;
        $fixture['admin'] = $admin ? 1 : 0;
        $this->db->insert('user', $fixture);
        if ($privileges !== []) {
            $role = Uuid::randomBytes();
            $this->db->insert('acl_role', ['id' => $role, 'name' => 's25-test-role-' . $id, 'privileges' => json_encode($privileges), 'created_at' => gmdate('Y-m-d H:i:s')]);
            $this->db->insert('acl_user_role', ['user_id' => $fixture['id'], 'acl_role_id' => $role, 'created_at' => gmdate('Y-m-d H:i:s')]);
        }

        return ['id' => $id, 'username' => $fixture['username'], 'password' => $password];
    }

    public static function licenseEnvironment(): string
    {
        $keys = sodium_crypto_sign_keypair();
        $_SERVER['APP_ENV'] = 'dev';
        $_SERVER[\Solu1Guard25\License\LicenseSettings::API_URL_ENV] = 'https://license.example.test';
        $_SERVER[\Solu1Guard25\License\LicenseSettings::PUBLIC_KEY_ENV] = base64_encode(sodium_crypto_sign_publickey($keys));

        return sodium_crypto_sign_secretkey($keys);
    }

    public static function writeLicense(\Symfony\Component\HttpKernel\KernelInterface $kernel, \Doctrine\DBAL\Connection $db, string $secretKey, ?array $features = \Solu1Guard25\License\Feature::ALL, string $plan = 'enterprise', int $ttl = 259200): void
    {
        $db->executeStatement('DELETE FROM s25_guard25_license');
        if ($features !== null) {
            $instanceId = (string) $kernel->getContainer()->get(\Solu1Guard25\License\LicenseService::class)->status()['instanceId'];
            $cipher = new \Solu1Guard25\License\LicenseKeyCipher((string) $kernel->getContainer()->getParameter('kernel.secret'));
            $db->insert('s25_guard25_license', [
                'id' => 1,
                'license_key' => $cipher->encrypt('S25-SW-TEST00-TEST00-TEST00-TEST00'),
                'key_hint' => 'S25-SW-TEST00-******-******-******',
                'instance_id' => $instanceId,
                'status' => 'active',
                'plan_id' => $plan,
                'features' => json_encode(array_values($features)),
                'token' => self::signLicenseToken($secretKey, $instanceId, $features, $plan, time() + $ttl),
                'token_expires_at' => gmdate('Y-m-d H:i:s.000', time() + $ttl),
                'last_checked_at' => gmdate('Y-m-d H:i:s.000'),
                'updated_at' => gmdate('Y-m-d H:i:s.000'),
            ]);
        }
        $kernel->getContainer()->get(\Solu1Guard25\License\Entitlements::class)->reset();
    }

    public static function signLicenseToken(string $secretKey, string $instanceId, array $features, string $plan = 'enterprise', ?int $exp = null, string $status = 'active', string $product = 'guard25-shopware'): string
    {
        $b64 = static fn (string $raw): string => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
        $payload = $b64((string) json_encode(['v' => 1, 'kid' => 'test', 'lic' => 'lic-test', 'sid' => $instanceId, 'prd' => $product, 'pln' => $plan,
            'st' => $status, 'feat' => array_values($features), 'iat' => time(), 'exp' => $exp ?? time() + 259200]));

        return 'v1.' . $payload . '.' . $b64(sodium_crypto_sign_detached('v1.' . $payload, $secretKey));
    }

    public function license(?array $features = \Solu1Guard25\License\Feature::ALL, string $plan = 'enterprise', int $ttl = 259200): void
    {
        self::writeLicense($this->kernel, $this->db, $this->licenseSecretKey, $features, $plan, $ttl);
    }

    public function installationId(): \Solu1Guard25\License\InstallationId
    {
        $instanceId = (string) $this->kernel->getContainer()->get(\Solu1Guard25\License\LicenseService::class)->status()['instanceId'];
        $provider = new class (substr($instanceId, 0, (int) strrpos($instanceId, '-'))) extends \Shopware\Core\Framework\App\ShopId\ShopIdProvider {
            public function __construct(private readonly string $fixedId)
            {
            }

            public function getShopId(): \Shopware\Core\Framework\App\ShopId\ShopId
            {
                return \Shopware\Core\Framework\App\ShopId\ShopId::v2($this->fixedId);
            }
        };

        return new \Solu1Guard25\License\InstallationId($provider);
    }

    public function licenseToken(string $instanceId, array $features, string $plan = 'enterprise', ?int $exp = null, string $status = 'active'): string
    {
        return self::signLicenseToken($this->licenseSecretKey, $instanceId, $features, $plan, $exp, $status);
    }

    /** @param array<string, mixed>|null $document */
    public function signRules(?array $document = null, ?string $instanceId = null, ?int $exp = null, ?string $secretKey = null): array
    {
        $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/detection-rules.json'), true, 512, JSON_THROW_ON_ERROR);
        $document = ($document ?? []) + ['v' => 1, 'version' => 'test', 'sid' => $instanceId ?? (string) $this->kernel->getContainer()->get(\Solu1Guard25\License\LicenseService::class)->status()['instanceId'],
            'iat' => time(), 'exp' => $exp ?? time() + 30 * 86400, 'malware' => null, 'probes' => $fixture['probes']];
        $b64 = static fn (string $raw): string => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
        $bundle = $b64((string) json_encode($document));

        return ['bundle' => $bundle, 'signature' => $b64(sodium_crypto_sign_detached('rules.v1.' . $bundle, $secretKey ?? $this->licenseSecretKey)), 'kid' => 'test'];
    }

    public function rules(?array $signed = null): void
    {
        $value = ($signed ?? $this->signRules()) + ['fetchedAt' => time()];
        $this->db->executeStatement(
            'INSERT INTO s25_guard25_state (state_key, state_value, updated_at) VALUES (:k, :v, UTC_TIMESTAMP(3)) ON DUPLICATE KEY UPDATE state_value = VALUES(state_value)',
            ['k' => \Solu1Guard25\Cloud\DetectionRules::STATE_KEY, 'v' => json_encode($value, JSON_THROW_ON_ERROR)]
        );
        $this->kernel->getContainer()->get(\Solu1Guard25\Cloud\DetectionRules::class)->forget();
    }

    public function auditCount(string $event): int
    {
        return (int) $this->db->fetchOne('SELECT COUNT(*) FROM s25_guard25_audit WHERE event = :e', ['e' => $event]);
    }

    public static function expect(bool $condition, string $message): void
    {
        if (!$condition) {
            throw new RuntimeException($message);
        }
    }

    public function run(callable $test, string $success): void
    {
        $startedAt = $this->db->fetchOne('SELECT UTC_TIMESTAMP(3)');
        $this->db->beginTransaction();
        try {
            $this->license();
            $test($this);
            echo $success . "\n";
        } finally {
            $this->db->rollBack();
            $this->kernel->getContainer()->get(\Solu1Guard25\Cloud\DetectionRules::class)->forget();
            foreach ($this->savedConfig as $key => $value) {
                $this->trusted(fn () => $this->config->set($key, $value));
            }
            $this->db->executeStatement("DELETE FROM s25_guard25_notification WHERE created_at >= :t AND status = 'pending'", ['t' => $startedAt]);
            $this->kernel->shutdown();
        }
    }
}
