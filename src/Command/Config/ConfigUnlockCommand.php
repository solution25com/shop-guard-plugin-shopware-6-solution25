<?php declare(strict_types=1);

namespace Solu1Guard25\Command\Config;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Solu1Guard25\ConfigLock\ConfigLockService;

#[AsCommand(name: 'solution25:guard25:config:unlock', description: 'Disable the security configuration lock, permanently or for a limited time (--duration)', aliases: ['s25:guard25:config:unlock'])]
final class ConfigUnlockCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('duration', 'd', InputOption::VALUE_REQUIRED, 'Temporary unlock, e.g. 15m, 30m, 1h, 2h (1 minute to 24 hours); locks again automatically')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'Confirm without prompt (deployment pipelines)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $seconds = null;
        if ($input->getOption('duration') !== null) {
            $seconds = ConfigLockService::parseDuration((string) $input->getOption('duration'));
            if ($seconds === null) {
                $io->error('Invalid duration. Use minutes or hours between 1m and 24h, e.g. 15m, 30m, 1h, 2h.');

                return ConfigCommandSupport::INVALID;
            }
        }
        if (ConfigLockService::environmentValue() === 'locked') {
            $io->error('The lock is enforced by the environment variable ' . ConfigLockService::ENV . '=locked. Remove it from the server environment to allow unlocking.');

            return ConfigCommandSupport::INVALID;
        }
        $io->warning(['Security Configuration Lock is being disabled' . ($seconds ? ' for ' . ConfigLockService::formatDuration($seconds) : '') . '.',
            'Authorized administrators will be able to modify security policies.', 'A compromised administrator account could weaken security protections.']);
        if (!$this->support->confirm($io, $input, 'Do you want to continue?')) {
            return ConfigCommandSupport::ABORTED;
        }
        $state = $this->support->lock->unlock(ConfigLockService::cliActor(), $seconds);
        $this->support->printState($io, $state);
        $io->caution($seconds ? 'Configuration locks automatically at ' . $state->expiresAt . ' UTC. Lock earlier with: bin/console solution25:guard25:config:lock'
            : 'Lock the configuration again after maintenance: bin/console solution25:guard25:config:lock');

        return ConfigCommandSupport::OK;
    }
}
