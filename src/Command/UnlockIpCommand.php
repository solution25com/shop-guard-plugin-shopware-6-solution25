<?php declare(strict_types=1);

namespace Solu1Guard25\Command;

use Psr\Log\LoggerInterface;
use Solu1Guard25\Authentication\LoginAttemptStore;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 's25:guard25:unlock-ip', description: 'Remove the Administration login lock of one IP address, or list active locks')]
final class UnlockIpCommand extends Command
{
    public function __construct(private readonly LoginAttemptStore $attempts, private readonly LoggerInterface $logger)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('ip', InputArgument::OPTIONAL, 'IPv4/IPv6 address or IPv6 /64 key; omit to list active locks');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $ip = $input->getArgument('ip');
        if ($ip === null) {
            $locks = $this->attempts->activeLocks(new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
            $io->table(['IP', 'Failures', 'Locked until (UTC)'], array_map(static fn (array $l) => [$l['ip'], $l['failures'], $l['locked_until']], $locks));

            return Command::SUCCESS;
        }
        $key = is_string($ip) ? LoginAttemptStore::normalizeKey($ip) : null;
        if ($key === null) {
            $io->error('Provide a valid IPv4/IPv6 address or an IPv6 /64 key as listed.');

            return Command::INVALID;
        }
        $ip = $key;
        if (!$this->attempts->unlock($ip)) {
            $io->note('No lock or failure history exists for ' . $ip . '.');

            return Command::SUCCESS;
        }
        $this->logger->warning('Solu1Guard25 security event', ['event' => 'admin_login.ip_lock_removed', 'client_ip' => $ip, 'result' => 'cli']);
        $io->success('Lock removed for ' . $ip . '.');

        return Command::SUCCESS;
    }
}
