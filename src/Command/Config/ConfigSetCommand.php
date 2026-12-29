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

#[AsCommand(name: 'solution25:guard25:config:set', description: 'Change one security setting (trusted server-side change; works while locked)', aliases: ['s25:guard25:config:set'])]
final class ConfigSetCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('key', InputArgument::REQUIRED, 'Setting name (e.g. twoFactorMode)')
            ->addArgument('value', InputArgument::OPTIONAL, 'New value (true/false, number, text; use \\n for new lines). Omit with --stdin.')
            ->addOption('stdin', null, InputOption::VALUE_NONE, 'Read the value from standard input (keeps it out of process lists and shell history)')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'Confirm weakening changes without prompt');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $field = $this->support->schema->field((string) $input->getArgument('key'));
        if ($field === null) {
            $io->error('Unknown setting. Run solution25:guard25:config:list.');

            return ConfigCommandSupport::INVALID;
        }
        $raw = $input->getOption('stdin') ? rtrim((string) stream_get_contents(STDIN), "\r\n") : $input->getArgument('value');
        if ($raw === null) {
            $io->error('Provide a value or use --stdin.');

            return ConfigCommandSupport::INVALID;
        }
        $value = $this->support->schema->cast($field['name'], (string) $raw);
        if (($error = $this->support->validationError($field['name'], $value)) !== null) {
            $io->error($error);

            return ConfigCommandSupport::INVALID;
        }
        $old = $this->support->schema->effective($field['name'])['value'];
        if ($this->support->schema->isWeakening($field['name'], $old, $value)) {
            $io->warning(['This change weakens a security protection.', (string) $field['impact']]);
            if (!$this->support->confirm($io, $input, 'Apply this change?')) {
                return ConfigCommandSupport::ABORTED;
            }
        }
        try {
            $this->support->apply([$field['name'] => $value]);
        } catch (\Throwable $e) {
            $io->error('Not changed: ' . $e->getMessage());

            return ConfigCommandSupport::INVALID;
        }
        $io->success($field['name'] . ': ' . ConfigCommandSupport::display($old, $field['sensitive']) . ' -> ' . ConfigCommandSupport::display($value, $field['sensitive']));

        return ConfigCommandSupport::OK;
    }
}
