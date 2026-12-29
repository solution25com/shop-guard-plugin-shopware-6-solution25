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

#[AsCommand(name: 'solution25:guard25:config:list', description: 'List all security settings with current, default and recommended values', aliases: ['s25:guard25:config:list'])]
final class ConfigListCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('category', 'c', InputOption::VALUE_REQUIRED, 'Only one category (authentication, login, api, uploads, storefront, extensions, monitoring, notifications, audit)')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Machine-readable output');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $stored = $this->support->schema->storedValues();
        $rows = [];
        $json = [];
        foreach ($this->support->schema->fields() as $name => $field) {
            if ($input->getOption('category') && $field['category'] !== $input->getOption('category')) {
                continue;
            }
            ['value' => $value, 'source' => $source] = $this->support->schema->effective($name, $stored);
            $rows[] = [$field['category'], $name, ConfigCommandSupport::display($value, $field['sensitive']), ConfigCommandSupport::display($field['default']),
                ConfigCommandSupport::display($field['recommended']), $source, $this->support->typeHint($field)];
            $json[$name] = ['label' => $field['label'], 'category' => $field['category'], 'value' => $field['sensitive'] ? null : $value, 'default' => $field['default'],
                'recommended' => $field['recommended'], 'source' => $source, 'type' => $this->support->typeHint($field), 'scope' => 'global'];
        }
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($json, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return ConfigCommandSupport::OK;
        }
        $io = new SymfonyStyle($input, $output);
        $io->table(['Category', 'Key', 'Current', 'Default', 'Recommended', 'Source', 'Type'], $rows);
        $io->text('Scope: all settings are global. Details: bin/console solution25:guard25:config:get <key>');

        return ConfigCommandSupport::OK;
    }
}
