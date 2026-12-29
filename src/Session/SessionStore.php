<?php declare(strict_types=1);

namespace Solu1Guard25\Session;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Shopware\Core\Framework\Uuid\Uuid;

final class SessionStore
{
    public const KIND_SESSION = 'session';
    public const KIND_CONFIRMATION = 'confirmation';

    private const FORMAT = 'Y-m-d H:i:s.v';

    public function __construct(
        private readonly Connection $connection,
        private readonly string $refreshTokenTtl = 'P1W',
        private readonly string $accessTokenTtl = 'PT10M',
    ) {
    }

    public static function hash(string $token): string
    {
        return hash('sha256', $token, true);
    }

    public function start(string $userId, string $kind, string $refreshToken, string $accessToken, ?string $refreshTokenId, ?string $ip, ?string $userAgent, \DateTimeImmutable $now): string
    {
        $id = Uuid::randomBytes();
        $time = $now->format(self::FORMAT);
        $this->connection->transactional(function (Connection $connection) use ($id, $userId, $kind, $refreshToken, $accessToken, $refreshTokenId, $ip, $userAgent, $now, $time): void {
            $connection->executeStatement(
                'INSERT INTO s25_guard25_admin_session (id, user_id, kind, refresh_hash, refresh_token_id, first_ip, last_ip, user_agent, created_at, last_used_at, expires_at)
                 VALUES (:id, :user, :kind, :refresh, :tid, :ip, :ip, :ua, :now, :now, :expires)',
                ['id' => $id, 'user' => Uuid::fromHexToBytes($userId), 'kind' => $kind, 'refresh' => self::hash($refreshToken), 'tid' => $refreshTokenId,
                    'ip' => self::ip($ip), 'ua' => $userAgent === null || $userAgent === '' ? null : mb_substr($userAgent, 0, 255), 'now' => $time,
                    'expires' => $this->expiry($now, $this->refreshTokenTtl, 604800)],
                ['id' => ParameterType::BINARY, 'user' => ParameterType::BINARY, 'refresh' => ParameterType::BINARY]
            );
            $this->addToken($connection, $id, $accessToken, false, $now);
        });

        return Uuid::fromBytesToHex($id);
    }

    public function rotate(string $oldRefreshToken, string $newRefreshToken, string $accessToken, ?string $refreshTokenId, ?string $ip, \DateTimeImmutable $now): bool
    {
        return $this->connection->transactional(function (Connection $connection) use ($oldRefreshToken, $newRefreshToken, $accessToken, $refreshTokenId, $ip, $now): bool {
            $row = $connection->fetchAssociative(
                'SELECT id, ended_at FROM s25_guard25_admin_session WHERE refresh_hash = :hash FOR UPDATE',
                ['hash' => self::hash($oldRefreshToken)],
                ['hash' => ParameterType::BINARY]
            );
            if ($row === false) {
                return false;
            }
            if ($row['ended_at'] !== null) {
                $this->addToken($connection, $row['id'], $accessToken, true, $now);
                if ($refreshTokenId !== null) {
                    $connection->executeStatement('DELETE FROM refresh_token WHERE token_id = :tid', ['tid' => $refreshTokenId]);
                }

                return true;
            }
            $connection->executeStatement(
                'UPDATE s25_guard25_admin_session SET refresh_hash = :refresh, refresh_token_id = :tid, last_ip = COALESCE(:ip, last_ip), last_used_at = :now, expires_at = :expires WHERE id = :id',
                ['refresh' => self::hash($newRefreshToken), 'tid' => $refreshTokenId, 'ip' => self::ip($ip), 'now' => $now->format(self::FORMAT),
                    'expires' => $this->expiry($now, $this->refreshTokenTtl, 604800), 'id' => $row['id']],
                ['refresh' => ParameterType::BINARY, 'id' => ParameterType::BINARY]
            );
            $this->addToken($connection, $row['id'], $accessToken, false, $now);

            return true;
        });
    }

    public function isRefreshEnded(string $refreshToken): bool
    {
        return (bool) $this->connection->fetchOne(
            'SELECT 1 FROM s25_guard25_admin_session WHERE refresh_hash = :hash AND ended_at IS NOT NULL',
            ['hash' => self::hash($refreshToken)],
            ['hash' => ParameterType::BINARY]
        );
    }

    public function isAccessRevoked(string $accessToken): bool
    {
        return (bool) $this->connection->fetchOne(
            'SELECT revoked FROM s25_guard25_session_token WHERE token_hash = :hash',
            ['hash' => self::hash($accessToken)],
            ['hash' => ParameterType::BINARY]
        );
    }

    /** @return array{id: string, user_id: string}|null */
    public function sessionOfToken(string $accessToken): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT LOWER(HEX(s.id)) AS id, LOWER(HEX(s.user_id)) AS user_id FROM s25_guard25_session_token t
             JOIN s25_guard25_admin_session s ON s.id = t.session_id WHERE t.token_hash = :hash AND t.revoked = 0 AND s.ended_at IS NULL',
            ['hash' => self::hash($accessToken)],
            ['hash' => ParameterType::BINARY]
        );

        return $row === false ? null : ['id' => (string) $row['id'], 'user_id' => (string) $row['user_id']];
    }

    /** @return list<array<string, mixed>> */
    public function active(string $userId, \DateTimeImmutable $now): array
    {
        return $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(id)) AS id, first_ip, last_ip, user_agent, created_at, last_used_at, expires_at FROM s25_guard25_admin_session
             WHERE user_id = :user AND kind = :kind AND ended_at IS NULL AND expires_at > :now ORDER BY last_used_at DESC LIMIT 100',
            ['user' => Uuid::fromHexToBytes($userId), 'kind' => self::KIND_SESSION, 'now' => $now->format(self::FORMAT)],
            ['user' => ParameterType::BINARY]
        );
    }

    public function owner(string $sessionId): ?string
    {
        if (!Uuid::isValid($sessionId)) {
            return null;
        }
        $user = $this->connection->fetchOne('SELECT LOWER(HEX(user_id)) FROM s25_guard25_admin_session WHERE id = :id AND ended_at IS NULL', ['id' => Uuid::fromHexToBytes($sessionId)], ['id' => ParameterType::BINARY]);

        return is_string($user) ? $user : null;
    }

    public function end(string $userId, string $sessionId, string $reason, \DateTimeImmutable $now): bool
    {
        if (!Uuid::isValid($sessionId)) {
            return false;
        }

        return $this->connection->transactional(fn (Connection $connection): bool => $this->endLocked($connection, Uuid::fromHexToBytes($userId), Uuid::fromHexToBytes($sessionId), $reason, $now));
    }

    public function endAll(string $userId, ?string $keepAccessToken, string $reason, \DateTimeImmutable $now): int
    {
        return $this->connection->transactional(function (Connection $connection) use ($userId, $keepAccessToken, $reason, $now): int {
            $user = Uuid::fromHexToBytes($userId);
            $keep = $keepAccessToken === null ? null : $this->sessionOfToken($keepAccessToken);
            $keep = $keep !== null && $keep['user_id'] === strtolower($userId) ? $keep : null;
            $keepId = $keep === null ? null : Uuid::fromHexToBytes($keep['id']);
            $ended = 0;
            $ids = $connection->fetchFirstColumn(
                'SELECT id FROM s25_guard25_admin_session WHERE user_id = :user AND ended_at IS NULL',
                ['user' => $user],
                ['user' => ParameterType::BINARY]
            );
            foreach ($ids as $id) {
                if ($keepId !== null && hash_equals($keepId, (string) $id)) {
                    continue;
                }
                if ($this->endLocked($connection, $user, (string) $id, $reason, $now)) {
                    ++$ended;
                }
            }

            if ($keepAccessToken === null) {
                $connection->executeStatement('DELETE FROM refresh_token WHERE user_id = :user', ['user' => $user], ['user' => ParameterType::BINARY]);
                $connection->executeStatement('DELETE FROM s25_guard25_verified_token WHERE user_id = :user', ['user' => $user], ['user' => ParameterType::BINARY]);
                $connection->executeStatement('DELETE FROM s25_guard25_verified_session WHERE user_id = :user', ['user' => $user], ['user' => ParameterType::BINARY]);

                return $ended;
            }

            $bearer = self::hash($keepAccessToken);
            $keepRow = $keepId === null ? false : $connection->fetchAssociative(
                'SELECT refresh_hash, refresh_token_id FROM s25_guard25_admin_session WHERE id = :id',
                ['id' => $keepId],
                ['id' => ParameterType::BINARY]
            );
            $keepRefresh = $keepRow !== false ? (string) $keepRow['refresh_hash'] : $connection->fetchOne(
                'SELECT refresh_hash FROM s25_guard25_verified_token WHERE token_hash = :hash AND user_id = :user',
                ['hash' => $bearer, 'user' => $user],
                ['hash' => ParameterType::BINARY, 'user' => ParameterType::BINARY]
            );
            $keepRefresh = is_string($keepRefresh) && $keepRefresh !== '' ? $keepRefresh : str_repeat("\0", 32);
            if ($keepRow !== false && is_string($keepRow['refresh_token_id']) && $keepRow['refresh_token_id'] !== '') {
                $connection->executeStatement(
                    'DELETE FROM refresh_token WHERE user_id = :user AND token_id <> :tid',
                    ['user' => $user, 'tid' => $keepRow['refresh_token_id']],
                    ['user' => ParameterType::BINARY]
                );
            }
            $connection->executeStatement(
                'DELETE FROM s25_guard25_verified_token WHERE user_id = :user AND token_hash <> :bearer AND (refresh_hash IS NULL OR refresh_hash <> :refresh)
                 AND token_hash NOT IN (SELECT token_hash FROM s25_guard25_session_token WHERE session_id = :keep)',
                ['user' => $user, 'bearer' => $bearer, 'refresh' => $keepRefresh, 'keep' => $keepId ?? str_repeat("\0", 16)],
                ['user' => ParameterType::BINARY, 'bearer' => ParameterType::BINARY, 'refresh' => ParameterType::BINARY, 'keep' => ParameterType::BINARY]
            );
            $connection->executeStatement(
                'DELETE FROM s25_guard25_verified_session WHERE user_id = :user AND refresh_hash <> :refresh',
                ['user' => $user, 'refresh' => $keepRefresh],
                ['user' => ParameterType::BINARY, 'refresh' => ParameterType::BINARY]
            );

            return $ended;
        });
    }

    public function refreshTokenIdIssuedSince(string $userId, string $since): ?string
    {
        $ids = $this->connection->fetchFirstColumn(
            'SELECT token_id FROM refresh_token WHERE user_id = :user AND issued_at >= :since LIMIT 2',
            ['user' => Uuid::fromHexToBytes($userId), 'since' => $since],
            ['user' => ParameterType::BINARY]
        );

        return count($ids) === 1 && is_string($ids[0]) ? $ids[0] : null;
    }

    private function endLocked(Connection $connection, string $user, string $id, string $reason, \DateTimeImmutable $now): bool
    {
        $row = $connection->fetchAssociative(
            'SELECT refresh_hash, refresh_token_id FROM s25_guard25_admin_session WHERE id = :id AND user_id = :user AND ended_at IS NULL FOR UPDATE',
            ['id' => $id, 'user' => $user],
            ['id' => ParameterType::BINARY, 'user' => ParameterType::BINARY]
        );
        if ($row === false) {
            return false;
        }
        $types = ['id' => ParameterType::BINARY, 'user' => ParameterType::BINARY, 'refresh' => ParameterType::BINARY];
        $connection->executeStatement(
            'UPDATE s25_guard25_admin_session SET ended_at = :now, end_reason = :reason WHERE id = :id',
            ['now' => $now->format(self::FORMAT), 'reason' => mb_substr($reason, 0, 64), 'id' => $id],
            ['id' => ParameterType::BINARY]
        );
        $connection->executeStatement('UPDATE s25_guard25_session_token SET revoked = 1 WHERE session_id = :id', ['id' => $id], ['id' => ParameterType::BINARY]);
        $connection->executeStatement(
            'DELETE FROM s25_guard25_verified_token WHERE user_id = :user AND (refresh_hash = :refresh OR token_hash IN (SELECT token_hash FROM s25_guard25_session_token WHERE session_id = :id))',
            ['user' => $user, 'refresh' => $row['refresh_hash'], 'id' => $id],
            $types
        );
        $connection->executeStatement(
            'DELETE FROM s25_guard25_verified_session WHERE refresh_hash = :refresh',
            ['refresh' => $row['refresh_hash']],
            ['refresh' => ParameterType::BINARY]
        );
        if (is_string($row['refresh_token_id']) && $row['refresh_token_id'] !== '') {
            $connection->executeStatement(
                'DELETE FROM refresh_token WHERE token_id = :tid AND user_id = :user',
                ['tid' => $row['refresh_token_id'], 'user' => $user],
                ['user' => ParameterType::BINARY]
            );
        }

        return true;
    }

    private function addToken(Connection $connection, string $sessionId, string $accessToken, bool $revoked, \DateTimeImmutable $now): void
    {
        $connection->executeStatement(
            'INSERT INTO s25_guard25_session_token (token_hash, session_id, revoked, expires_at) VALUES (:hash, :session, :revoked, :expires)
             ON DUPLICATE KEY UPDATE revoked = GREATEST(revoked, VALUES(revoked))',
            ['hash' => self::hash($accessToken), 'session' => $sessionId, 'revoked' => $revoked ? 1 : 0, 'expires' => $this->expiry($now, $this->accessTokenTtl, 600, 3600)],
            ['hash' => ParameterType::BINARY, 'session' => ParameterType::BINARY]
        );
    }

    private function expiry(\DateTimeImmutable $now, string $ttl, int $fallbackSeconds, int $marginSeconds = 0): string
    {
        try {
            $until = $now->add(new \DateInterval($ttl));
        } catch (\Throwable) {
            $until = $now->modify('+' . $fallbackSeconds . ' seconds');
        }

        return $until->modify('+' . $marginSeconds . ' seconds')->format(self::FORMAT);
    }

    private static function ip(?string $ip): ?string
    {
        return $ip === null || $ip === '' ? null : substr($ip, 0, 45);
    }
}
