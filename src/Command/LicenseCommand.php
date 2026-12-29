<?php declare(strict_types=1);

namespace Solu1Guard25\Command;

use Solu1Guard25\License\LicenseService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 'solution25:guard25:license', description: 'Show, activate, check or disconnect the guard25 license', aliases: ['s25:guard25:license'])]
final class LicenseCommand extends Command
{
    private const ACTIONS = ['status', 'activate', 'check-in', 'reconnect', 'deactivate'];

    public function __construct(private readonly LicenseService $license)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('action', InputArgument::OPTIONAL, implode('|', self::ACTIONS), 'status')
            ->addArgument('key', InputArgument::OPTIONAL, 'License key (activate)')
            ->addOption('share-usage-data', null, InputOption::VALUE_NONE, 'activate: send the hourly usage figures with the license check')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Print the status as JSON')
            ->addOption('force', null, InputOption::VALUE_NONE, 'deactivate: remove the license locally even if the license service could not release it');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $action = (string) $input->getArgument('action');
        if (!\in_array($action, self::ACTIONS, true)) {
            $io->error('Unknown action. Use: ' . implode(', ', self::ACTIONS));

            return self::INVALID;
        }

        $code = self::SUCCESS;
        if ($action === 'activate') {
            $key = $input->getArgument('key');
            if (!\is_string($key) || $key === '') {
                $io->error('Provide the license key.');

                return self::INVALID;
            }
            $result = $this->license->activate($key, 'CLI', $input->getOption('share-usage-data') ? true : null);
            if (!$result['ok']) {
                $io->error('Activation failed: ' . ($result['error'] ?? 'unknown'));
                $code = self::FAILURE;
            }
        } elseif ($action === 'check-in' || $action === 'reconnect') {
            $this->license->checkIn($action === 'reconnect');
        } elseif ($action === 'deactivate') {
            $result = $this->license->deactivate('CLI', 'CLI', (bool) $input->getOption('force'));
            if (!$result['ok']) {
                $io->error('The license service could not release the license (' . ($result['error'] ?? 'unknown') . '). Try again later, or use --force to remove it locally only; the license then stays bound to this shop on the license service.');
                $code = self::FAILURE;
            }
        }

        $status = $this->license->status();
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($status, \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES));
        } else {
            $io->definitionList(...array_map(static fn (string $field, mixed $value): array => [$field => match (true) {
                $value === null, $value === [] => '—',
                \is_bool($value) => $value ? 'yes' : 'no',
                \is_array($value) => array_is_list($value) ? implode(', ', $value) : (string) json_encode($value, \JSON_UNESCAPED_SLASHES),
                default => (string) $value,
            }], array_keys($status), $status));
        }

        return $code === self::SUCCESS && $action !== 'status' && $action !== 'deactivate' && !$status['active'] ? self::FAILURE : $code;
    }
}
