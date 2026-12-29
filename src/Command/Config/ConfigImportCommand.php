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

#[AsCommand(name: 'solution25:guard25:config:import', description: 'Validate and import security settings from a JSON export (all-or-nothing)', aliases: ['s25:guard25:config:import'])]
final class ConfigImportCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('file', InputArgument::REQUIRED, 'JSON file created by solution25:guard25:config:export')
            ->addOption('dry-run', null, InputOption::VALUE_NONE, 'Validate and show the changes without applying them')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'Confirm (required for weakening changes in non-interactive runs)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $data = json_decode((string) @file_get_contents((string) $input->getArgument('file')), true);
        if (!is_array($data) || !is_array($data['settings'] ?? null)) {
            $io->error('Not a valid export file (expected {"settings": {...}}).');

            return ConfigCommandSupport::INVALID;
        }
        $errors = [];
        $changes = [];
        $weakening = [];
        $stored = $this->support->schema->storedValues();
        foreach ($data['settings'] as $name => $value) {
            $name = (string) $name;
            if (preg_match('/lock/i', $name) && !$this->support->schema->has($name)) {
                $errors[] = $name . ': the configuration lock cannot be imported (server-managed, use config:lock / config:unlock)';
                continue;
            }
            $field = $this->support->schema->field($name);
            if ($field === null) {
                $errors[] = $name . ': unknown setting';
                continue;
            }
            if ($field['sensitive']) {
                $errors[] = $name . ': sensitive settings cannot be imported; use config:set --stdin';
                continue;
            }
            $value = is_string($value) && $field['type'] !== 'bool' && $field['type'] !== 'int' ? $value : (is_string($value) ? $this->support->schema->cast($name, $value) : $value);
            if (($error = $this->support->validationError($name, $value)) !== null) {
                $errors[] = $error;
                continue;
            }
            $old = $this->support->schema->effective($name, $stored)['value'];
            if ($old !== $value) {
                $changes[$name] = $value;
                if ($this->support->schema->isWeakening($name, $old, $value)) {
                    $weakening[] = $name . ': ' . ConfigCommandSupport::display($old) . ' -> ' . ConfigCommandSupport::display($value);
                }
            }
        }
        if ($errors !== []) {
            $io->error(array_merge(['Import refused, nothing was changed:'], $errors));

            return ConfigCommandSupport::INVALID;
        }
        if ($changes === []) {
            $io->success('No changes: the stored configuration already matches the file.');

            return ConfigCommandSupport::OK;
        }
        $io->table(['Setting', 'New value'], array_map(static fn ($k, $v) => [$k, ConfigCommandSupport::display($v)], array_keys($changes), $changes));
        if ($weakening !== []) {
            $io->warning(array_merge(['These changes weaken protections:'], $weakening));
        }
        if ($input->getOption('dry-run')) {
            $io->note('Dry run: ' . count($changes) . ' change(s) validated, nothing applied.');

            return ConfigCommandSupport::OK;
        }
        if (($weakening !== [] || !$input->getOption('yes')) && !$this->support->confirm($io, $input, 'Apply ' . count($changes) . ' change(s)?')) {
            return ConfigCommandSupport::ABORTED;
        }
        try {
            $this->support->apply($changes);
        } catch (\Throwable $e) {
            $io->error('Import failed, nothing was changed: ' . $e->getMessage());

            return ConfigCommandSupport::INVALID;
        }
        $this->support->securityLogger->warning('Security configuration imported', ['event' => 'configuration.imported', 'count' => (string) count($changes),
            'changes' => mb_substr(implode(', ', array_keys($changes)), 0, 2000), 'actor' => ConfigLockService::cliActor(), 'source' => 'CLI',
            'severity' => $weakening !== [] ? 'high' : 'medium']);
        $io->success(count($changes) . ' setting(s) imported.');

        return ConfigCommandSupport::OK;
    }
}
