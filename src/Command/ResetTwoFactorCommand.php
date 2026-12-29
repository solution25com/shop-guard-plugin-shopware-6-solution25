<?php declare(strict_types=1);

namespace Solu1Guard25\Command;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Uuid\Uuid;
use Solu1Guard25\Authentication\TwoFactor\TwoFactorStore;
use Solu1Guard25\Session\SessionService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 's25:guard25:reset-2fa', description: 'Reset the second factor of one Administration user')]
final class ResetTwoFactorCommand extends Command
{
    public function __construct(
        private readonly Connection $connection,
        private readonly TwoFactorStore $store,
        private readonly LoggerInterface $logger,
        private readonly ?SessionService $sessions = null,
    )
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('user', InputArgument::REQUIRED, 'Exact Administration user UUID or username');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $identifier = $input->getArgument('user');
        if (!is_string($identifier) || $identifier === '') {
            $io->error('Provide a user UUID or username.');
            return Command::INVALID;
        }
        $row = Uuid::isValid($identifier)
            ? $this->connection->fetchAssociative('SELECT id, username FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($identifier)])
            : $this->connection->fetchAssociative('SELECT id, username FROM user WHERE username = :username', ['username' => $identifier]);
        if ($row === false) {
            $io->error('User not found.');
            return Command::FAILURE;
        }
        $id = $row['id'];
        $userId = Uuid::fromBytesToHex($id);
        if (!$input->isInteractive() || !$io->confirm(sprintf('Reset 2FA for "%s" (%s)?', $row['username'], $userId), false)) {
            $io->error('Interactive confirmation is required.');
            return Command::FAILURE;
        }
        $this->store->disable($userId);
        $this->logger->warning('Solu1Guard25 security event', ['event' => 'two_factor.cli_reset', 'user_id' => $userId]);
        $this->sessions?->endAfterCredentialChange($userId, 'two-factor reset', null, ['actor' => 'CLI / deployment (no Administration user)', 'actor_id' => null, 'source' => 'CLI']);
        $io->success('The user must enroll again if policy requires two-factor authentication.');
        return Command::SUCCESS;
    }
}
