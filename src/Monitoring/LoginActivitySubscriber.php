<?php declare(strict_types=1);

namespace Solu1Guard25\Monitoring;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class LoginActivitySubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly Connection $connection,
        private readonly LoggerInterface $securityLogger,
        private readonly string $appSecret,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::RESPONSE => ['onResponse', -10]];
    }

    public function onResponse(ResponseEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::ACTIVITY_LOG)) {
            return;
        }
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$event->getResponse()->isSuccessful()
            || $request->attributes->get('_route') !== 'api.oauth.token' || $request->request->get('grant_type') !== 'password') {
            return;
        }
        $username = $request->request->get('username');
        $ip = $request->getClientIp();
        if (!is_string($username) || $username === '' || $ip === null) {
            return;
        }
        try {
            $this->track($username, $ip);
        } catch (\Throwable) {
            // Tracking is informational and never affects the login response.
        }
    }

    private function track(string $username, string $ip): void
    {
        $user = $this->connection->fetchAssociative('SELECT id, username FROM user WHERE username = :u', ['u' => $username]);
        if ($user === false) {
            return;
        }
        $now = gmdate('Y-m-d H:i:s');
        $hash = hash_hmac('sha256', 'admin-ip:' . $ip, $this->appSecret, true);
        $knownCount = (int) $this->connection->fetchOne('SELECT COUNT(*) FROM s25_guard25_known_ip WHERE user_id = :id', ['id' => $user['id']]);
        $inserted = $this->connection->executeStatement(
            'INSERT INTO s25_guard25_known_ip (user_id, ip_hash, first_seen_at, last_seen_at) VALUES (:id, :hash, :now, :now)
             ON DUPLICATE KEY UPDATE last_seen_at = VALUES(last_seen_at)',
            ['id' => $user['id'], 'hash' => $hash, 'now' => $now],
            ['id' => ParameterType::BINARY, 'hash' => ParameterType::BINARY]
        );
        if ($inserted === 1 && $knownCount > 0) {
            $this->securityLogger->info('Administration login from a new IP address', [
                'event' => 'admin_login.new_ip',
                'user_id' => bin2hex($user['id']),
                'target' => (string) $user['username'],
                'client_ip' => $ip,
                'severity' => 'low',
            ]);
        }
    }
}
