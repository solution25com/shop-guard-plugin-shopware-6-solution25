<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication\TwoFactor;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Shopware\Core\Framework\Uuid\Uuid;

/** Persistence for a user's pending and active second factor. */
final class TwoFactorStore
{
    /** Upper bound for trusting one access token; Shopware's JWT expiry is shorter. */
    private const ACCESS_TRUST_SECONDS = 3600;

    public function __construct(
        private readonly Connection $connection,
        private readonly SecretCipher $cipher,
        private readonly Totp $totp,
        private readonly RecoveryCodes $recoveryCodes,
    ) {
    }

    /** @return array{secret: string, uri: string} */
    public function beginEnrollment(string $userId, string $accountName, \DateTimeImmutable $now, string $issuer = 'Shopware Administration'): array
    {
        if ($this->isEnabled($userId)) {
            throw new \Symfony\Component\HttpKernel\Exception\ConflictHttpException('Two-factor authentication is already enrolled');
        }
        $secret = $this->totp->generateSecret();
        $this->connection->executeStatement(<<<'SQL'
            INSERT INTO s25_guard25_2fa (user_id, pending_secret, pending_expires_at, enabled, last_accepted_step, updated_at)
            VALUES (:id, :secret, :expires, 0, -1, :updated)
            ON DUPLICATE KEY UPDATE pending_secret = IF(enabled = 0, VALUES(pending_secret), pending_secret), pending_expires_at = IF(enabled = 0, VALUES(pending_expires_at), pending_expires_at), updated_at = VALUES(updated_at)
            SQL, [
                'id' => Uuid::fromHexToBytes($userId),
                'secret' => $this->cipher->encrypt($secret),
                'expires' => $now->modify('+10 minutes')->format('Y-m-d H:i:s.v'),
                'updated' => $now->format('Y-m-d H:i:s.v'),
            ]);

        $issuer = str_replace(':', '', $issuer);
        $label = rawurlencode($issuer . ':' . $accountName);
        $encodedIssuer = rawurlencode($issuer);

        return ['secret' => $secret, 'uri' => "otpauth://totp/{$label}?secret={$secret}&issuer={$encodedIssuer}&algorithm=SHA1&digits=6&period=30"];
    }

    /** @return list<string>|null Returns recovery codes once, only after verified enrollment. */
    public function confirmEnrollment(string $userId, string $code, \DateTimeImmutable $now, ?string $token = null, ?string $refreshToken = null, int $sessionSeconds = 43200): ?array
    {
        return $this->connection->transactional(function (Connection $connection) use ($userId, $code, $now, $token, $refreshToken, $sessionSeconds): ?array {
            $row = $connection->fetchAssociative(
                'SELECT pending_secret, pending_expires_at, last_accepted_step FROM s25_guard25_2fa WHERE user_id = :id AND enabled = 0 FOR UPDATE',
                ['id' => Uuid::fromHexToBytes($userId)]
            );
            if (!$row || !$row['pending_secret'] || $row['pending_expires_at'] <= $now->format('Y-m-d H:i:s.v')) {
                return null;
            }

            $secret = $this->cipher->decrypt((string) $row['pending_secret']);
            $step = $this->totp->matchStep($secret, $code, $now->getTimestamp(), (int) $row['last_accepted_step']);
            if ($step === null) {
                return null;
            }

            $codes = $this->recoveryCodes->generate();
            $id = Uuid::fromHexToBytes($userId);
            $connection->executeStatement(
                'UPDATE s25_guard25_2fa SET secret = pending_secret, pending_secret = NULL, pending_expires_at = NULL, enabled = 1, last_accepted_step = :step, updated_at = :now WHERE user_id = :id',
                ['id' => $id, 'step' => $step, 'now' => $now->format('Y-m-d H:i:s.v')]
            );
            foreach ($codes as $recoveryCode) {
                $connection->insert('s25_guard25_recovery_code', [
                    'user_id' => $id,
                    'code_hash' => hex2bin($this->cipher->hashRecoveryCode($recoveryCode)),
                ]);
            }

            if ($token !== null) {
                $this->rememberVerifiedToken($token, $userId, $now, $refreshToken, $sessionSeconds);
            }

            return $codes;
        });
    }

    public function consumeRecoveryCode(string $userId, string $code): bool
    {
        $affected = $this->connection->executeStatement(
            'DELETE FROM s25_guard25_recovery_code WHERE user_id = :id AND code_hash = :hash',
            ['id' => Uuid::fromHexToBytes($userId), 'hash' => hex2bin($this->cipher->hashRecoveryCode($code))]
        );

        return $affected === 1;
    }

    public function isEnabled(string $userId): bool
    {
        return (bool) $this->connection->fetchOne(
            'SELECT enabled FROM s25_guard25_2fa WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($userId)]
        );
    }

    public function recoveryCodesLeft(string $userId): int
    {
        return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM s25_guard25_recovery_code WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($userId)]);
    }

    public function accountLabel(string $userId): ?string
    {
        $username = $this->connection->fetchOne('SELECT username FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($userId)]);

        return is_string($username) ? $username : null;
    }

    /** @return array{admin: bool}|null */
    public function userFlags(string $userId): ?array
    {
        $admin = $this->connection->fetchOne('SELECT admin FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($userId)]);

        return $admin === false ? null : ['admin' => (bool) $admin];
    }

    public function isAdministrator(string $userId): bool
    {
        return (bool) $this->connection->fetchOne('SELECT admin FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($userId)]);
    }

    public function graceDeadline(string $userId): ?string
    {
        $value = $this->connection->fetchOne('SELECT grace_deadline FROM s25_guard25_2fa WHERE user_id = :id', ['id' => Uuid::fromHexToBytes($userId)]);
        return is_string($value) ? $value : null;
    }

    /**
     * The deadline is fixed on the user's first protected request and never
     * extended. Hot path: one indexed read; the write happens only once.
     */
    public function isWithinGracePeriod(string $userId, int $days, \DateTimeImmutable $now): bool
    {
        if ($days <= 0) {
            return false;
        }
        $id = Uuid::fromHexToBytes($userId);
        $time = $now->format('Y-m-d H:i:s.v');
        $stored = $this->connection->fetchOne('SELECT grace_deadline FROM s25_guard25_2fa WHERE user_id = :id', ['id' => $id]);
        if (!is_string($stored)) {
            $this->connection->executeStatement(
                'INSERT INTO s25_guard25_2fa (user_id, grace_deadline, updated_at) VALUES (:id, :deadline, :now)
                 ON DUPLICATE KEY UPDATE grace_deadline = COALESCE(grace_deadline, VALUES(grace_deadline))',
                ['id' => $id, 'deadline' => $now->modify('+' . min($days, 365) . ' days')->format('Y-m-d H:i:s.v'), 'now' => $time]
            );
            // Re-read: a concurrent first request may have won the insert.
            $stored = $this->connection->fetchOne('SELECT grace_deadline FROM s25_guard25_2fa WHERE user_id = :id', ['id' => $id]);
        }

        return is_string($stored) && $stored > $time;
    }

    /** @return list<string> */
    public function regenerateRecoveryCodes(string $userId): array
    {
        return $this->connection->transactional(function (Connection $connection) use ($userId): array {
            $id = Uuid::fromHexToBytes($userId);
            $enabled = $connection->fetchOne('SELECT enabled FROM s25_guard25_2fa WHERE user_id = :id FOR UPDATE', ['id' => $id]);
            if (!(bool) $enabled) {
                throw new \DomainException('Two-factor authentication is not enabled');
            }

            $connection->delete('s25_guard25_recovery_code', ['user_id' => $id]);
            $codes = $this->recoveryCodes->generate();
            foreach ($codes as $code) {
                $connection->insert('s25_guard25_recovery_code', [
                    'user_id' => $id,
                    'code_hash' => hex2bin($this->cipher->hashRecoveryCode($code)),
                ]);
            }

            return $codes;
        });
    }

    /**
     * Removes the factor, recovery codes and every trusted token/session. The row
     * is kept with an expired grace deadline, so a reset or disable never opens a
     * new password-only grace window: if policy requires 2FA, the user must enroll
     * on the next request.
     */
    public function disable(string $userId): void
    {
        $id = Uuid::fromHexToBytes($userId);
        $this->connection->transactional(function (Connection $connection) use ($id): void {
            $connection->delete('s25_guard25_recovery_code', ['user_id' => $id]);
            $connection->delete('s25_guard25_verified_token', ['user_id' => $id]);
            $connection->delete('s25_guard25_verified_session', ['user_id' => $id]);
            $connection->executeStatement(
                'UPDATE s25_guard25_2fa SET secret = NULL, pending_secret = NULL, pending_expires_at = NULL, enabled = 0,
                    grace_deadline = LEAST(COALESCE(grace_deadline, UTC_TIMESTAMP(3)), UTC_TIMESTAMP(3)), updated_at = UTC_TIMESTAMP(3)
                 WHERE user_id = :id',
                ['id' => $id]
            );
        });
    }

    public function verifyCode(string $userId, string $code, \DateTimeImmutable $now): bool
    {
        return $this->connection->transactional(function (Connection $connection) use ($userId, $code, $now): bool {
            $id = Uuid::fromHexToBytes($userId);
            $row = $connection->fetchAssociative(
                'SELECT secret, last_accepted_step FROM s25_guard25_2fa WHERE user_id = :id AND enabled = 1 FOR UPDATE',
                ['id' => $id]
            );
            if (!$row || !$row['secret']) {
                return false;
            }

            $step = $this->totp->matchStep(
                $this->cipher->decrypt((string) $row['secret']),
                $code,
                $now->getTimestamp(),
                (int) $row['last_accepted_step']
            );
            if ($step === null) {
                return false;
            }

            $connection->update('s25_guard25_2fa', [
                'last_accepted_step' => $step,
                'updated_at' => $now->format('Y-m-d H:i:s.v'),
            ], ['user_id' => $id]);

            return true;
        });
    }

    /**
     * Trusts the presented access token and, when supplied, starts or refreshes
     * the verified session bound to its refresh token.
     */
    public function rememberVerifiedToken(string $token, string $userId, \DateTimeImmutable $now, ?string $refreshToken = null, int $sessionSeconds = 43200): void
    {
        $this->connection->transactional(function (Connection $connection) use ($token, $userId, $now, $refreshToken, $sessionSeconds): void {
            $user = Uuid::fromHexToBytes($userId);
            $time = $now->format('Y-m-d H:i:s.v');
            $refreshHash = $refreshToken !== null && $refreshToken !== '' ? self::hash($refreshToken) : null;
            if ($refreshHash === null) {
                // Re-verification on an access token that already belongs to a session.
                $existing = $connection->fetchOne(
                    'SELECT refresh_hash FROM s25_guard25_verified_token WHERE token_hash = :hash AND user_id = :user',
                    ['hash' => self::hash($token), 'user' => $user],
                    ['hash' => ParameterType::BINARY, 'user' => ParameterType::BINARY]
                );
                $refreshHash = is_string($existing) && $existing !== '' ? $existing : null;
            }

            if ($refreshHash !== null) {
                $connection->executeStatement(
                    'INSERT INTO s25_guard25_verified_session (refresh_hash, user_id, verified_at, expires_at) VALUES (:hash, :user, :now, :expires)
                     ON DUPLICATE KEY UPDATE verified_at = IF(user_id = VALUES(user_id), VALUES(verified_at), verified_at)',
                    ['hash' => $refreshHash, 'user' => $user, 'now' => $time, 'expires' => $now->modify('+' . max(300, $sessionSeconds) . ' seconds')->format('Y-m-d H:i:s.v')],
                    ['hash' => ParameterType::BINARY, 'user' => ParameterType::BINARY]
                );
            }

            $connection->executeStatement(
                'INSERT INTO s25_guard25_verified_token (token_hash, user_id, refresh_hash, expires_at, verified_at) VALUES (:token_hash, :user_id, :refresh_hash, :expires_at, :verified_at)
                 ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at), verified_at = VALUES(verified_at), refresh_hash = COALESCE(VALUES(refresh_hash), refresh_hash)',
                [
                    'token_hash' => self::hash($token),
                    'user_id' => $user,
                    'refresh_hash' => $refreshHash,
                    'expires_at' => $now->modify('+' . self::ACCESS_TRUST_SECONDS . ' seconds')->format('Y-m-d H:i:s.v'),
                    'verified_at' => $time,
                ],
                ['token_hash' => ParameterType::BINARY, 'user_id' => ParameterType::BINARY, 'refresh_hash' => ParameterType::BINARY]
            );
        });
    }

    /**
     * Moves a verified session to the rotated refresh token and trusts the new
     * access token. The original verification time is kept, so sensitive-action
     * recency is not reset by an automatic refresh.
     */
    public function rotateSession(string $oldRefreshToken, string $newRefreshToken, string $newAccessToken, \DateTimeImmutable $now): bool
    {
        return $this->connection->transactional(function (Connection $connection) use ($oldRefreshToken, $newRefreshToken, $newAccessToken, $now): bool {
            $old = self::hash($oldRefreshToken);
            $time = $now->format('Y-m-d H:i:s.v');
            $row = $connection->fetchAssociative(
                'SELECT user_id, verified_at, expires_at FROM s25_guard25_verified_session WHERE refresh_hash = :hash AND expires_at > :now FOR UPDATE',
                ['hash' => $old, 'now' => $time],
                ['hash' => ParameterType::BINARY]
            );
            $connection->delete('s25_guard25_verified_session', ['refresh_hash' => $old], ['refresh_hash' => ParameterType::BINARY]);
            if ($row === false) {
                return false;
            }

            $new = self::hash($newRefreshToken);
            $connection->insert('s25_guard25_verified_session', [
                'refresh_hash' => $new,
                'user_id' => $row['user_id'],
                'verified_at' => $row['verified_at'],
                'expires_at' => $row['expires_at'],
            ], ['refresh_hash' => ParameterType::BINARY, 'user_id' => ParameterType::BINARY]);

            $accessExpiry = $now->modify('+' . self::ACCESS_TRUST_SECONDS . ' seconds')->format('Y-m-d H:i:s.v');
            $connection->executeStatement(
                'INSERT INTO s25_guard25_verified_token (token_hash, user_id, refresh_hash, expires_at, verified_at) VALUES (:token, :user, :refresh, :expires, :verified)
                 ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at), verified_at = VALUES(verified_at), refresh_hash = VALUES(refresh_hash)',
                ['token' => self::hash($newAccessToken), 'user' => $row['user_id'], 'refresh' => $new,
                    'expires' => min($accessExpiry, (string) $row['expires_at']), 'verified' => $row['verified_at']],
                ['token' => ParameterType::BINARY, 'user' => ParameterType::BINARY, 'refresh' => ParameterType::BINARY]
            );

            return true;
        });
    }

    public function transferTrust(string $verifiedToken, string $newToken, string $userId, \DateTimeImmutable $now): bool
    {
        $user = Uuid::fromHexToBytes($userId);
        $row = $this->connection->fetchAssociative(
            'SELECT refresh_hash, expires_at, verified_at FROM s25_guard25_verified_token WHERE token_hash = :hash AND user_id = :user AND expires_at > :now',
            ['hash' => self::hash($verifiedToken), 'user' => $user, 'now' => $now->format('Y-m-d H:i:s.v')],
            ['hash' => ParameterType::BINARY, 'user' => ParameterType::BINARY]
        );
        if ($row === false || hash_equals($verifiedToken, $newToken)) {
            return false;
        }
        $this->connection->executeStatement(
            'INSERT INTO s25_guard25_verified_token (token_hash, user_id, refresh_hash, expires_at, verified_at) VALUES (:token, :user, :refresh, :expires, :verified)
             ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at), verified_at = VALUES(verified_at), refresh_hash = VALUES(refresh_hash)',
            ['token' => self::hash($newToken), 'user' => $user, 'refresh' => $row['refresh_hash'],
                'expires' => min($now->modify('+' . self::ACCESS_TRUST_SECONDS . ' seconds')->format('Y-m-d H:i:s.v'), (string) $row['expires_at']),
                'verified' => $row['verified_at']],
            ['token' => ParameterType::BINARY, 'user' => ParameterType::BINARY, 'refresh' => ParameterType::BINARY]
        );

        return true;
    }

    /** @param int|null $maxAgeSeconds When set, the factor must also have been entered within this many seconds. */
    public function isTokenVerified(string $token, string $userId, \DateTimeImmutable $now, ?int $maxAgeSeconds = null): bool
    {
        $sql = 'SELECT 1 FROM s25_guard25_verified_token WHERE token_hash = :hash AND user_id = :id AND expires_at > :now';
        $params = ['hash' => self::hash($token), 'id' => Uuid::fromHexToBytes($userId), 'now' => $now->format('Y-m-d H:i:s.v')];
        if ($maxAgeSeconds !== null) {
            $sql .= ' AND verified_at > :cutoff';
            $params['cutoff'] = $now->modify('-' . $maxAgeSeconds . ' seconds')->format('Y-m-d H:i:s.v');
        }

        return (bool) $this->connection->fetchOne($sql, $params, ['hash' => ParameterType::BINARY, 'id' => ParameterType::BINARY]);
    }

    private static function hash(string $token): string
    {
        return hash('sha256', $token, true);
    }
}
