<?php declare(strict_types=1);

namespace Solu1Guard25\Command;

use Solu1Guard25\Authentication\LoginAttemptStore;
use Solu1Guard25\Firewall\IpBanService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 's25:guard25:ban',
    description: 'List storefront and site-wide IP bans, ban an address for the whole shop, or remove a ban (--remove)',
    aliases: ['solution25:guard25:ban'],
)]
final class FirewallBanCommand extends Command
{
    public function __construct(private readonly IpBanService $bans)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('ip', InputArgument::OPTIONAL, 'IPv4/IPv6 address (or IPv6 /64 key with --remove); omit to list bans')
            ->addOption('hours', null, InputOption::VALUE_REQUIRED, 'Ban duration in hours; omit for a permanent ban')
            ->addOption('note', null, InputOption::VALUE_REQUIRED, 'Note shown in the Security Center')
            ->addOption('remove', null, InputOption::VALUE_NONE, 'Remove the ban (and the recorded storefront failures) of the address');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $ip = $input->getArgument('ip');
        $actor = 'CLI (system user ' . (get_current_user() ?: 'unknown') . ')';

        if (!\is_string($ip)) {
            $io->table(['IP', 'Active', 'Reason', 'Blocks', 'Bans', 'Last ban (UTC)', 'Until (UTC)', 'Note'], array_map(static fn (array $b): array => [
                $b['ip'], $b['active'] ? 'yes' : 'expired', $b['reason'], $b['scope'] === IpBanService::SCOPE_SITE ? 'whole shop' : 'storefront login',
                $b['lockoutCount'], $b['lastLockoutAt'], $b['expiresAt'] ?? 'permanent', $b['note'] ?? '',
            ], $this->bans->listBans()));

            return Command::SUCCESS;
        }

        if ($input->getOption('remove')) {
            $key = LoginAttemptStore::normalizeKey($ip);
            if ($key === null) {
                $io->error('Provide a valid IPv4/IPv6 address or an IPv6 /64 key as listed.');

                return Command::FAILURE;
            }
            $this->bans->unban($key, $actor) ? $io->success($key . ' is unbanned.') : $io->warning($key . ' was not banned.');

            return Command::SUCCESS;
        }

        if (filter_var($ip, \FILTER_VALIDATE_IP) === false) {
            $io->error('Provide a valid IPv4 or IPv6 address.');

            return Command::FAILURE;
        }
        $hours = $input->getOption('hours');
        if ($hours !== null && (!ctype_digit((string) $hours) || (int) $hours < 1)) {
            $io->error('--hours must be a positive number.');

            return Command::FAILURE;
        }
        $note = $input->getOption('note');
        if (!$this->bans->ban($ip, $hours !== null ? (int) $hours : null, \is_string($note) ? $note : null, $actor)) {
            $io->error($ip . ' is in a trusted network or private, so it cannot be banned.');

            return Command::FAILURE;
        }
        $io->success(\sprintf('%s is banned from the whole shop %s.', $ip, $hours !== null ? 'for ' . $hours . ' hours' : 'permanently'));

        return Command::SUCCESS;
    }
}
