<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Authentication\TwoFactor\TwoFactorStore;

final class LicenseReauthenticator
{
    public function __construct(
        private readonly Connection $connection,
        private readonly TwoFactorStore $twoFactor,
        private readonly LoggerInterface $securityLogger,
    ) {
    }

    public function verify(string $userId, #[\SensitiveParameter] mixed $password, #[\SensitiveParameter] mixed $code): bool
    {
        if (!Uuid::isValid($userId) || !\is_string($password) || $password === '' || \strlen($password) > 4096) {
            return false;
        }
        $hash = $this->connection->fetchOne('SELECT `password` FROM `user` WHERE `id` = :id AND `active` = 1', ['id' => Uuid::fromHexToBytes($userId)]);
        if (!\is_string($hash) || $hash === '' || !password_verify($password, $hash)) {
            $this->audit('license.reauthentication_failed', $userId, 'password');

            return false;
        }
        if (!$this->twoFactor->isEnabled($userId)) {
            return true;
        }
        if (!\is_string($code) || trim($code) === '' || \strlen($code) > 64) {
            $this->audit('two_factor.verification_failed', $userId, 'license');

            return false;
        }
        try {
            if ($this->twoFactor->verifyCode($userId, trim($code), new \DateTimeImmutable('now', new \DateTimeZone('UTC')))) {
                return true;
            }
            if ($this->twoFactor->consumeRecoveryCode($userId, trim($code))) {
                $this->audit('two_factor.recovery_used', $userId, 'recovery_code', (string) $this->twoFactor->recoveryCodesLeft($userId));

                return true;
            }
        } catch (\Throwable) {
        }
        $this->audit('two_factor.verification_failed', $userId, 'license');

        return false;
    }

    public function needsCode(string $userId): bool
    {
        return Uuid::isValid($userId) && $this->twoFactor->isEnabled($userId);
    }

    private function audit(string $event, string $userId, string $method, ?string $count = null): void
    {
        $this->securityLogger->warning('Solu1Guard25 security event', array_filter([
            'event' => $event,
            'user_id' => $userId,
            'method' => $method,
            'count' => $count,
        ], static fn (?string $value): bool => $value !== null));
    }
}
