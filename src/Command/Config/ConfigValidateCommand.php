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

#[AsCommand(name: 'solution25:guard25:config:validate', description: 'Validate stored security settings, dependencies and configuration integrity', aliases: ['s25:guard25:config:validate'])]
final class ConfigValidateCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('accept-current', null, InputOption::VALUE_NONE, 'After investigating an integrity failure: accept the stored values as the new reference (audited)')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'Confirm --accept-current without prompt');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $problems = [];
        $stored = $this->support->schema->storedValues();
        foreach ($stored as $name => $value) {
            if (!$this->support->schema->has($name)) {
                $problems[] = 'Unknown stored key ' . $name . ' (not defined in config.xml)';
            } elseif ($value !== null && !$this->support->validator->isValid($name, $value)) {
                $problems[] = 'Invalid stored value for ' . $name;
            }
        }
        $value = fn (string $n) => $this->support->schema->effective($n, $stored)['value'];
        $warnings = [];
        foreach ($this->support->schema->fields() as $name => $field) {
            foreach ($field['depends'] as $dependency) {
                $dep = $value($dependency);
                if ($field['type'] === 'bool' && $value($name) === true && ($dep === false || $dep === '' || $dep === 'disabled')) {
                    $warnings[] = $name . ' has no effect while ' . $dependency . ' is off';
                }
            }
            if (!array_key_exists($name, $stored) && !$this->support->schema->isStatic($name)) {
                $warnings[] = $name . ' is not stored (runtime may read it as off); store the default with: solution25:guard25:config:reset ' . $name;
            }
            if ($this->support->schema->isStatic($name)) {
                $warnings[] = $name . ' is pinned by static YAML configuration (shopware.system_config)';
            }
        }
        foreach ($this->support->schema->salesChannelOverrides() as $key) {
            $problems[] = 'Sales-channel specific value for ' . $key . ' (not supported)';
        }
        $integrity = $this->support->integrity->verify();
        if ($integrity['status'] === 'failed') {
            $problems[] = 'Integrity: ' . $integrity['explanation'];
        }
        if ($input->getOption('accept-current')) {
            if (!$this->support->confirm($io, $input, 'Accept the currently stored values as the new integrity reference?')) {
                return ConfigCommandSupport::ABORTED;
            }
            $this->support->integrity->refreshReference();
            $this->support->securityLogger->warning('Configuration integrity reference accepted', ['event' => 'configuration.integrity_accepted',
                'actor' => ConfigLockService::cliActor(), 'source' => 'CLI', 'severity' => 'medium']);
            $io->success('Current values accepted as integrity reference.');
        }
        $io->section('Lock');
        $io->text($this->support->lock->state()->mode . ' (' . $this->support->lock->state()->source . ')');
        $io->section('Integrity');
        $io->text($integrity['status'] . ': ' . $integrity['explanation']);
        if ($warnings !== []) {
            $io->section('Warnings');
            $io->listing($warnings);
        }
        if ($problems !== []) {
            $io->error($problems);

            return ConfigCommandSupport::INVALID;
        }
        $io->success('Security configuration is valid.');

        return ConfigCommandSupport::OK;
    }
}
