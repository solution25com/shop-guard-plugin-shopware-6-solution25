<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner\Stage;

use Doctrine\DBAL\Connection;
use Solu1Guard25\Monitoring\SecurityState;
use Solu1Guard25\Password\PasswordCheckStore;
use Solu1Guard25\Password\WeakPasswordWordlist;
use Solu1Guard25\Scanner\IssueStore;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\ScanSettings;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\StageResult;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Passwords at risk, without ever storing or showing a password:
 * - Administration accounts: results of the weak password audit (built-in word list, checked in the background)
 *   and passwords found in data breaches at login (Have I Been Pwned).
 * - Customers on old Shopware 5 hashes (MD5/SHA) and customers whose password was found in data breaches at login.
 * - Customers using one of the most common passwords, guessed against the stored hash in capped batches and
 *   continued in the next scan. Only the built-in word list is used, never names, emails or shop data: values an
 *   administrator can edit must not feed a guess, or renaming a customer would turn the scan into a password oracle.
 */
final class PasswordStrengthStage implements ScanStageInterface
{
    private const CUSTOMER_BATCH = 20;
    /** The most likely candidates of the built-in list; each guess costs a full hash round. */
    private const CUSTOMER_GUESSES = 12;
    private const CURSOR_KEY = 'scan_customer_password_cursor';

    public function __construct(
        private readonly Connection $connection,
        private readonly ScanSettings $config,
        private readonly SecurityState $state,
        private readonly IssueStore $issueStore,
        private readonly PasswordCheckStore $passwordChecks,
        private readonly WeakPasswordWordlist $wordlist,
    ) {
    }

    public static function getName(): string
    {
        return 'passwords';
    }

    public function runsIn(string $mode): bool
    {
        return $mode === ScanService::MODE_FULL;
    }

    public function run(ScanRun $run): StageResult
    {
        return ($run->cursor['phase'] ?? 'accounts') === 'accounts'
            ? $this->checkAccounts($run)
            : $this->checkCustomers($run, (int) ($run->cursor['admins'] ?? 0), (int) ($run->cursor['checked'] ?? 0), (bool) ($run->cursor['partial'] ?? false));
    }

    private function checkAccounts(ScanRun $run): StageResult
    {
        $weak = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(`user`.`id`)) AS `id`, `user`.`username`, `user`.`email`, `user`.`admin`, `audit`.`category`
             FROM `s25_guard25_weak_password` `audit` INNER JOIN `user` ON `user`.`id` = `audit`.`user_id`
             WHERE `audit`.`status` = :weak AND `user`.`active` = 1',
            ['weak' => 'weak']
        );
        foreach ($weak as $user) {
            $run->report('admin_weak_password', (bool) $user['admin'] ? 'critical' : 'high',
                'Administration password is easy to guess (found by the weak password audit)',
                'admin_user', $user['id'], \sprintf('%s (%s)', $user['username'], $user['email']), ['category' => $user['category']]);
        }

        foreach ($this->passwordChecks->breachedAdmins() as $admin) {
            $run->report('admin_breached_password', 'critical',
                \sprintf('Administration password appears %s times in data breaches (login stopped until it is changed)', number_format((int) $admin['breach_count'])),
                'admin_user', $admin['id'], $admin['label'], ['count' => (int) $admin['breach_count'], 'since' => $admin['breached_at']]);
        }

        $legacy = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(`id`)) AS `id`, `email`, `first_name`, `last_name` FROM `customer`
             WHERE `legacy_password` IS NOT NULL AND `guest` = 0 LIMIT 1000'
        );
        foreach ($legacy as $customer) {
            $run->report('customer_legacy_hash', 'medium', 'Customer password stored with an old, weak hash (from Shopware 5)', 'customer',
                $customer['id'], \sprintf('%s (%s %s)', $customer['email'], $customer['first_name'], $customer['last_name']));
        }
        $this->issueStore->resolveTypeExceptSubjects('customer_legacy_hash', 'customer', array_column($legacy, 'id'));

        $breached = $this->passwordChecks->breachedCustomers(1000);
        foreach ($breached as $customer) {
            $run->report('customer_breached_password', 'high',
                \sprintf('Customer password appears %s times in data breaches', number_format((int) $customer['breach_count'])),
                'customer', $customer['id'], $customer['label'], ['count' => (int) $customer['breach_count'], 'since' => $customer['breached_at']]);
        }

        $admins = (int) $this->connection->fetchOne('SELECT COUNT(*) FROM `user` WHERE `active` = 1');

        return StageResult::continue(['phase' => 'customers', 'admins' => $admins, 'checked' => 0, 'partial' => \count($breached) >= 1000]);
    }

    private function checkCustomers(ScanRun $run, int $admins, int $checked, bool $partial): StageResult
    {
        $limit = $this->config->getCustomerPasswordCheckLimit();
        if ($limit === 0 || $checked >= $limit) {
            return StageResult::done($this->summary($admins, $checked), complete: !$partial);
        }

        $after = (string) ($this->state->get(self::CURSOR_KEY) ?? '');
        $customers = $this->connection->fetchAllAssociative(
            'SELECT LOWER(HEX(`id`)) AS `id`, `email`, `first_name`, `last_name`, `password` FROM `customer`
             WHERE `guest` = 0 AND `password` IS NOT NULL AND `legacy_password` IS NULL AND `id` > :after
             ORDER BY `id` LIMIT ' . self::CUSTOMER_BATCH,
            ['after' => $after !== '' ? Uuid::fromHexToBytes($after) : '']
        );

        $guesses = array_column(\array_slice($this->wordlist->candidates('quick'), 0, self::CUSTOMER_GUESSES), 0);
        foreach ($customers as $customer) {
            if ($this->guess((string) $customer['password'], $guesses)) {
                $run->report('customer_obvious_password', 'high', 'Customer uses one of the most common passwords', 'customer', $customer['id'],
                    \sprintf('%s (%s %s)', $customer['email'], $customer['first_name'], $customer['last_name']));
            } else {
                $this->issueStore->resolveSubject('customer_obvious_password', 'customer', $customer['id']);
            }
        }

        $checked += \count($customers);
        // Remember where we stopped; start from the beginning again after the last customer.
        $this->state->set(self::CURSOR_KEY, \count($customers) < self::CUSTOMER_BATCH ? '' : end($customers)['id']);

        if (\count($customers) < self::CUSTOMER_BATCH) {
            return StageResult::done($this->summary($admins, $checked), complete: !$partial);
        }

        return StageResult::continue(['phase' => 'customers', 'admins' => $admins, 'checked' => $checked, 'partial' => $partial]);
    }

    private function summary(int $admins, int $customers): string
    {
        return \sprintf('%d admin accounts (weak password audit, leaked passwords) and %d customer passwords checked', $admins, $customers);
    }

    /**
     * @param list<string> $guesses
     */
    private function guess(string $hash, array $guesses): bool
    {
        foreach ($guesses as $guess) {
            if ($hash !== '' && password_verify((string) $guess, $hash)) {
                return true;
            }
        }

        return false;
    }
}
