<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * Weak password audit: compares the stored password hash of every Administration user with a list of easily guessed
 * passwords (WeakPasswordWordlist) using password_verify(), exactly like a login would.
 *
 * - Only the words hardcoded in WeakPasswordWordlist are tested. Nothing editable in the Administration (settings, shop
 *   name, sales channel or user names) influences the candidates, so the audit cannot be used as a password oracle by
 *   planting a guess and watching which account gets flagged.
 *
 * - Nothing is stored in plain text: the result table keeps the status, the pattern category and a SHA-256 fingerprint of
 *   the hash (to notice password changes). The matching password itself is never stored, logged, mailed or shown.
 * - Every comparison costs a full bcrypt/argon round (about 70 ms at cost 10, 280 ms at cost 12), so the audit works in
 *   time-limited batches and resumes where it stopped. An account is checked once per password; a changed password or a
 *   changed word list starts that account again.
 * - One run at a time (MySQL named lock); concurrent callers return "busy".
 */
final class WeakPasswordAudit
{
    private const PREFIX = 'Solu1Guard25.config.';
    private const LOCK = 's25_guard25_weak_password_audit';
    private const CATEGORY_TEXT = [
        'common' => 'a well-known common password',
        'brand' => 'a common word from the built-in list (e.g. shopware, solution25, admin, a city or season) with a simple pattern',
    ];

    public function __construct(
        private readonly Connection $connection,
        private readonly SystemConfigService $config,
        private readonly WeakPasswordWordlist $wordlist,
        private readonly LoggerInterface $securityLogger,
    ) {
    }

    public function enabled(): bool
    {
        return $this->config->get(self::PREFIX . 'weakPasswordAuditEnabled') !== false; // default on
    }

    public function depth(): string
    {
        $depth = $this->config->get(self::PREFIX . 'weakPasswordAuditDepth');

        return is_string($depth) && in_array($depth, WeakPasswordWordlist::DEPTHS, true) ? $depth : 'standard';
    }

    public static function categoryText(?string $category): string
    {
        return self::CATEGORY_TEXT[$category ?? ''] ?? 'an easily guessed password';
    }

    /** @return list<string> shop name, sales channel names and domains */
    public function shopWords(): array
    {
        $words = [];
        $shopName = $this->config->get('core.basicInformation.shopName');
        if (is_string($shopName)) {
            $words[] = $shopName;
        }
        foreach ($this->connection->fetchFirstColumn('SELECT DISTINCT name FROM sales_channel_translation WHERE name IS NOT NULL') as $name) {
            $words[] = (string) $name;
        }
        foreach ($this->connection->fetchFirstColumn('SELECT DISTINCT url FROM sales_channel_domain') as $url) {
            $words[] = (string) $url;
        }

        return $words;
    }

    /**
     * Checks accounts until every account is done or the time budget is used up (0 = no limit, for the CLI).
     *
     * @param callable(string, int, int): void|null $progress called with (username, checked, total)
     *
     * @return array{busy: bool, complete: bool, accounts: int, found: int, checked: int}
     */
    public function run(float $budgetSeconds, ?string $userIdHex = null, bool $restart = false, ?string $depth = null, ?callable $progress = null): array
    {
        $result = ['busy' => false, 'complete' => true, 'accounts' => 0, 'found' => 0, 'checked' => 0];
        if ((int) $this->connection->fetchOne('SELECT GET_LOCK(:name, 0)', ['name' => self::LOCK]) !== 1) {
            return ['busy' => true, 'complete' => false] + $result;
        }
        try {
            $depth = in_array($depth, WeakPasswordWordlist::DEPTHS, true) ? $depth : $this->depth();
            $deadline = $budgetSeconds > 0 ? microtime(true) + $budgetSeconds : null;
            // Built-in words only (identical for every account; see class comment).
            $candidates = $this->wordlist->candidates($depth);
            $signature = hash('sha256', $depth . "\0" . implode("\0", array_column($candidates, 0)), true);
            $total = count($candidates);
            $states = [];
            foreach ($this->connection->fetchAllAssociative('SELECT LOWER(HEX(user_id)) AS id, hash_fingerprint, list_signature, status, checked FROM s25_guard25_weak_password') as $row) {
                $states[$row['id']] = $row;
            }
            $sql = 'SELECT LOWER(HEX(id)) AS id, username, admin, password FROM user';
            $params = [];
            if ($userIdHex !== null) {
                $sql .= ' WHERE id = :id';
                $params['id'] = hex2bin($userIdHex) ?: '';
            }
            $users = $this->connection->fetchAllAssociative($sql . ' ORDER BY active DESC, admin DESC, username', $params);

            foreach ($users as $user) {
                $hash = (string) $user['password'];
                $fingerprint = hash('sha256', $hash, true);
                $state = $states[$user['id']] ?? null;
                $stale = $state === null || !hash_equals((string) $state['hash_fingerprint'], $fingerprint) || !hash_equals((string) $state['list_signature'], $signature);
                if ($state !== null && $state['status'] === 'weak' && !hash_equals((string) $state['hash_fingerprint'], $fingerprint)) {
                    $this->securityLogger->info('Weak Administration password replaced', [
                        'event' => 'password.weak_resolved', 'user_id' => $user['id'], 'target' => (string) $user['username'],
                        'result' => 'password changed after a weak password was reported', 'severity' => 'low',
                    ]);
                }
                if (!$stale && !$restart && in_array($state['status'], ['weak', 'ok', 'unsupported'], true)) {
                    continue;
                }
                $checked = $stale || $restart ? 0 : (int) $state['checked'];
                if ($stale || $restart) {
                    // Reset first, so a "replaced" event is logged once even if this batch ends before the account is done.
                    $this->save($user['id'], $fingerprint, $signature, $depth, 'pending', 0, $total, null);
                }
                if ($hash === '' || password_get_info($hash)['algoName'] === 'unknown') {
                    $this->save($user['id'], $fingerprint, $signature, $depth, 'unsupported', 0, $total, null);
                    continue;
                }
                ++$result['accounts'];
                $found = null;
                while ($checked < $total) {
                    if ($deadline !== null && microtime(true) >= $deadline) {
                        $this->save($user['id'], $fingerprint, $signature, $depth, 'pending', $checked, $total, null);
                        $result['complete'] = false;

                        return $result;
                    }
                    [$candidate, $category] = $candidates[$checked];
                    ++$checked;
                    ++$result['checked'];
                    if (password_verify($candidate, $hash)) {
                        $found = $category;
                        break;
                    }
                    if ($progress !== null && $checked % 25 === 0) {
                        $progress((string) $user['username'], $checked, $total);
                    }
                }
                if ($progress !== null) {
                    $progress((string) $user['username'], $checked, $total);
                }
                $this->save($user['id'], $fingerprint, $signature, $depth, $found !== null ? 'weak' : 'ok', $checked, $total, $found);
                if ($found !== null) {
                    ++$result['found'];
                    $this->securityLogger->warning('Weak Administration password detected', [
                        'event' => 'password.weak_detected', 'user_id' => $user['id'], 'target' => (string) $user['username'],
                        'result' => 'matches ' . self::categoryText($found), 'severity' => (int) $user['admin'] === 1 ? 'critical' : 'high',
                        'method' => $depth, 'role' => (int) $user['admin'] === 1 ? 'administrator' : 'member',
                    ]);
                }
            }

            return $result;
        } finally {
            $this->connection->executeStatement('DO RELEASE_LOCK(:name)', ['name' => self::LOCK]);
        }
    }

    /** Clears stored results so the next run checks every account again. */
    public function restart(): void
    {
        $this->connection->executeStatement('DELETE FROM s25_guard25_weak_password');
    }

    /**
     * @return array{enabled: bool, depth: string, users: list<array<string, mixed>>, summary: array<string, int>}
     */
    public function status(): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(u.id)) AS id, u.username, u.admin, u.active, w.status, w.category, w.checked, w.total, w.depth,
                    w.detected_at, w.checked_at, (w.hash_fingerprint = UNHEX(SHA2(u.password, 256))) AS current
               FROM user u LEFT JOIN s25_guard25_weak_password w ON w.user_id = u.id
              ORDER BY u.active DESC, u.admin DESC, u.username'
        );
        $summary = ['weak' => 0, 'ok' => 0, 'pending' => 0, 'unsupported' => 0];
        $users = [];
        foreach ($rows as $row) {
            $status = $row['status'] === null || (int) $row['current'] !== 1 ? 'pending' : (string) $row['status'];
            $summary[$status] = ($summary[$status] ?? 0) + 1;
            $users[] = [
                'id' => $row['id'], 'username' => $row['username'], 'admin' => (int) $row['admin'] === 1, 'active' => (int) $row['active'] === 1,
                'status' => $status, 'category' => $status === 'weak' ? $row['category'] : null,
                'categoryText' => $status === 'weak' ? self::categoryText($row['category']) : null,
                'checked' => $status === 'pending' && (int) $row['current'] !== 1 ? 0 : (int) $row['checked'], 'total' => (int) $row['total'],
                'depth' => $row['depth'], 'detectedAt' => $row['detected_at'], 'checkedAt' => $row['checked_at'],
            ];
        }

        return ['enabled' => $this->enabled(), 'depth' => $this->depth(), 'users' => $users, 'summary' => $summary];
    }

    private function save(string $userId, string $fingerprint, string $signature, string $depth, string $status, int $checked, int $total, ?string $category): void
    {
        $this->connection->executeStatement(
            'INSERT INTO s25_guard25_weak_password (user_id, hash_fingerprint, list_signature, depth, status, category, checked, total, detected_at, checked_at)
             VALUES (:id, :fp, :sig, :depth, :status, :category, :checked, :total, IF(:status = \'weak\', UTC_TIMESTAMP(3), NULL), UTC_TIMESTAMP(3))
             ON DUPLICATE KEY UPDATE detected_at = IF(VALUES(status) = \'weak\', COALESCE(detected_at, VALUES(detected_at)), NULL),
                hash_fingerprint = VALUES(hash_fingerprint), list_signature = VALUES(list_signature), depth = VALUES(depth),
                status = VALUES(status), category = VALUES(category), checked = VALUES(checked), total = VALUES(total), checked_at = VALUES(checked_at)',
            ['id' => hex2bin($userId), 'fp' => $fingerprint, 'sig' => $signature, 'depth' => $depth, 'status' => $status,
                'category' => $category, 'checked' => $checked, 'total' => $total]
        );
    }
}
