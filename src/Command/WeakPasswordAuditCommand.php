<?php declare(strict_types=1);

namespace Solu1Guard25\Command;

use Solu1Guard25\Password\WeakPasswordAudit;
use Solu1Guard25\Password\WeakPasswordWordlist;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 'solution25:guard25:password-audit', description: 'Check every Administration password hash against the built-in list of easily guessed passwords (shopware, solution25#, admin123, ...)', aliases: ['s25:guard25:password-audit'])]
final class WeakPasswordAuditCommand extends Command
{
    public function __construct(private readonly WeakPasswordAudit $audit)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('user', 'u', InputOption::VALUE_REQUIRED, 'Only this username')
            ->addOption('depth', null, InputOption::VALUE_REQUIRED, 'quick | standard | thorough (default: configured depth)')
            ->addOption('restart', null, InputOption::VALUE_NONE, 'Check every account again, ignoring stored results')
            ->addOption('status', null, InputOption::VALUE_NONE, 'Only show the stored results')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Machine-readable output')
            ->addOption('fail-on-weak', null, InputOption::VALUE_NONE, 'Exit with code 2 when a weak password is known (CI/monitoring)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $depth = $input->getOption('depth');
        if ($depth !== null && !in_array($depth, WeakPasswordWordlist::DEPTHS, true)) {
            $io->error('--depth must be quick, standard or thorough.');

            return Command::INVALID;
        }
        $userId = null;
        if (is_string($input->getOption('user'))) {
            $match = array_values(array_filter($this->audit->status()['users'], static fn (array $u) => $u['username'] === $input->getOption('user')));
            if ($match === []) {
                $io->error('Unknown username.');

                return Command::INVALID;
            }
            $userId = $match[0]['id'];
        }

        if (!$input->getOption('status')) {
            $json = (bool) $input->getOption('json');
            $current = '';
            $progress = $json ? null : static function (string $user, int $checked, int $total) use ($io, &$current): void {
                if ($user !== $current) {
                    $current = $user;
                    $io->writeln(sprintf('Checking <info>%s</info> (%d candidates)…', $user, $total));
                }
            };
            $restart = (bool) $input->getOption('restart');
            if ($restart && $userId === null) {
                $this->audit->restart();
            }
            $result = $this->audit->run(0, $userId, $restart && $userId !== null, $depth, $progress);
            if ($result['busy']) {
                $io->warning('Another weak password audit is running (scheduled task or Administration). Try again later.');

                return Command::FAILURE;
            }
        }

        $status = $this->audit->status();
        $users = $userId === null ? $status['users'] : array_values(array_filter($status['users'], static fn (array $u) => $u['id'] === $userId));
        if ($input->getOption('json')) {
            $output->writeln(json_encode(['depth' => $depth ?? $status['depth'], 'summary' => $status['summary'], 'users' => $users], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
        } else {
            $io->table(['User', 'Role', 'Active', 'Result', 'Pattern', 'Checked', 'Last check (UTC)'], array_map(static fn (array $u) => [
                $u['username'], $u['admin'] ? 'administrator' : 'member', $u['active'] ? 'yes' : 'no', strtoupper((string) $u['status']),
                $u['categoryText'] ?? '—', $u['checked'] . ' / ' . $u['total'], $u['checkedAt'] ?? '—',
            ], $users));
            $weak = count(array_filter($users, static fn (array $u) => $u['status'] === 'weak'));
            $weak > 0
                ? $io->error(sprintf('%d account(s) use an easily guessed password. Ask them to change it now (the password itself is never shown).', $weak))
                : $io->success('No easily guessed password found in the checked candidates.');
        }

        $weak = count(array_filter($users, static fn (array $u) => $u['status'] === 'weak'));

        return $input->getOption('fail-on-weak') && $weak > 0 ? 2 : Command::SUCCESS;
    }
}
