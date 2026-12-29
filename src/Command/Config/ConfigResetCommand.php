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

#[AsCommand(name: 'solution25:guard25:config:reset', description: 'Reset one security setting to its default value', aliases: ['s25:guard25:config:reset'])]
final class ConfigResetCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('key', InputArgument::REQUIRED, 'Setting name')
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
        $old = $this->support->schema->effective($field['name'])['value'];
        if ($this->support->schema->isWeakening($field['name'], $old, $field['default'])) {
            $io->warning(['The default value is weaker than the current value.', (string) $field['impact']]);
            if (!$this->support->confirm($io, $input, 'Reset to the default?')) {
                return ConfigCommandSupport::ABORTED;
            }
        }
        try {
            // Store the default explicitly: the plugin reads some unset keys as "off".
            $this->support->apply([$field['name'] => $field['default']]);
        } catch (\Throwable $e) {
            $io->error('Not changed: ' . $e->getMessage());

            return ConfigCommandSupport::INVALID;
        }
        $this->support->securityLogger->notice('Security setting reset to default', ['event' => 'configuration.reset', 'setting' => $field['key'],
            'old_value' => ConfigCommandSupport::display($old, $field['sensitive']), 'new_value' => ConfigCommandSupport::display($field['default'], $field['sensitive']),
            'actor' => ConfigLockService::cliActor(), 'source' => 'CLI']);
        $io->success($field['name'] . ' reset to ' . ConfigCommandSupport::display($field['default'], $field['sensitive']));

        return ConfigCommandSupport::OK;
    }
}
