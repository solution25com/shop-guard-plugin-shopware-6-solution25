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

#[AsCommand(name: 'solution25:guard25:config:lock', description: 'Enable the security configuration lock (cancels a temporary unlock)', aliases: ['s25:guard25:config:lock'])]
final class ConfigLockCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $state = $this->support->lock->lock(ConfigLockService::cliActor());
        $io->success(['Security Configuration Lock: ENABLED', 'Administration configuration editing: BLOCKED', 'Admin API configuration writes: BLOCKED',
            'Trusted CLI configuration management: ALLOWED', 'All security configurations are now protected.']);
        if ($state->source === 'environment') {
            $io->note('The lock is also enforced by ' . ConfigLockService::ENV . '=locked.');
        }

        return ConfigCommandSupport::OK;
    }
}
