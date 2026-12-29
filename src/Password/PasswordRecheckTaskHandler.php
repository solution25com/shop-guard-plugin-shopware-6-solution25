<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTaskHandler;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * A stored password hash cannot be checked against new breaches (keeping a checkable copy would make passwords
 * easier to crack after a database leak). Instead, Administration users whose password was not checked within
 * adminPasswordRecheckDays lose their saved logins (refresh tokens) and log in with their password again, which
 * checks it against the latest breach data.
 */
final class PasswordRecheckTaskHandler extends ScheduledTaskHandler
{
    public function __construct(
        EntityRepository $scheduledTaskRepository,
        LoggerInterface $exceptionLogger,
        private readonly PasswordCheckStore $store,
        private readonly LeakedPasswordSettings $settings,
        private readonly LoggerInterface $securityLogger,
        private readonly Entitlements $entitlements,
    ) {
        parent::__construct($scheduledTaskRepository, $exceptionLogger);
    }

    public function run(): void
    {
        if (!$this->entitlements->allows(Feature::LEAKED_PASSWORDS)) {
            return;
        }
        $days = $this->settings->recheckDays();
        if ($days === 0 || !$this->settings->enabled()) {
            return;
        }

        $ended = $this->store->endStaleAdminSessions($days);
        if ($ended > 0) {
            $this->securityLogger->info('Saved Administration logins ended for a password re-check', [
                'event' => 'password.recheck_sessions_ended', 'count' => (string) $ended, 'result' => $days . ' days',
            ]);
        }
    }
}
