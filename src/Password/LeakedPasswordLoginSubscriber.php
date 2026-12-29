<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Uuid\Uuid;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * After a successful Administration password login, the password the user just typed is checked against Have I
 * Been Pwned (only a 5-character SHA-1 prefix leaves the server). A leaked password marks the account; from then
 * on LeakedPasswordGate restricts every session of it until a new password is set. Clean results record the
 * check time, which drives the periodic re-login (PasswordRecheckTask). Nothing about the password is stored.
 */
final class LeakedPasswordLoginSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly PwnedPasswords $pwnedPasswords,
        private readonly PasswordCheckStore $store,
        private readonly LeakedPasswordSettings $settings,
        private readonly Connection $connection,
        private readonly LoggerInterface $securityLogger,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::RESPONSE => ['onResponse', -10]];
    }

    public function onResponse(ResponseEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::LEAKED_PASSWORDS)) {
            return;
        }
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$event->getResponse()->isSuccessful() || !$request->isMethod('POST')
            || $request->getPathInfo() !== '/api/oauth/token' || $request->request->get('grant_type') !== 'password'
            // The "confirm your password" dialog of a running session is not a new login.
            || str_contains((string) $request->request->get('scope', ''), 'user-verified')
            || !$this->settings->enabled()) {
            return;
        }

        $password = $request->request->get('password');
        $username = $request->request->get('username');
        if (!\is_string($password) || $password === '' || !\is_string($username)) {
            return;
        }
        $user = $this->connection->fetchAssociative('SELECT LOWER(HEX(`id`)) AS `id`, `username`, `email` FROM `user` WHERE `username` = :u', ['u' => $username]);
        if ($user === false) {
            return;
        }

        $count = $this->pwnedPasswords->breachCount($password);
        if ($count === null) {
            return; // service unreachable: the next login checks again
        }
        if ($count === 0) {
            $this->store->markClean(PasswordCheckStore::ADMIN, $user['id']);

            return;
        }

        if ($this->store->markBreached(PasswordCheckStore::ADMIN, $user['id'], $count)) {
            $this->securityLogger->warning('Administration login with a leaked password', [
                'event' => 'password.leaked_login', 'user_id' => $user['id'], 'target' => $user['email'] ?: $user['username'],
                'count' => (string) $count, 'client_ip' => $request->getClientIp(),
            ]);
        }
    }
}
