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

#[AsCommand(name: 'solution25:guard25:config:export', description: 'Export the non-sensitive security settings as JSON', aliases: ['s25:guard25:config:export'])]
final class ConfigExportCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('file', 'f', InputOption::VALUE_REQUIRED, 'Write to this file instead of standard output');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $stored = $this->support->schema->storedValues();
        $settings = [];
        foreach ($this->support->schema->fields() as $name => $field) {
            if (!$field['sensitive']) {
                $settings[$name] = $this->support->schema->effective($name, $stored)['value'];
            }
        }
        $json = (string) json_encode(['format' => 'solu1-guard25-config', 'version' => 1, 'exportedAt' => gmdate('c'), 'settings' => $settings],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($input->getOption('file')) {
            if (file_put_contents((string) $input->getOption('file'), $json . "\n") === false) {
                (new SymfonyStyle($input, $output))->error('Could not write the file.');

                return ConfigCommandSupport::INVALID;
            }
            (new SymfonyStyle($input, $output))->success(count($settings) . ' settings exported to ' . $input->getOption('file') . ' (the configuration lock is not part of the export).');

            return ConfigCommandSupport::OK;
        }
        $output->writeln($json);

        return ConfigCommandSupport::OK;
    }
}
