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

#[AsCommand(name: 'solution25:guard25:config:get', description: 'Show one security setting with documentation', aliases: ['s25:guard25:config:get'])]
final class ConfigGetCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('key', InputArgument::REQUIRED, 'Setting name (e.g. twoFactorMode) or full key');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $field = $this->support->schema->field((string) $input->getArgument('key'));
        if ($field === null) {
            $io->error('Unknown setting. Run solution25:guard25:config:list.');

            return ConfigCommandSupport::INVALID;
        }
        ['value' => $value, 'source' => $source] = $this->support->schema->effective($field['name']);
        $io->title($field['label']);
        $io->definitionList(
            ['Key' => $field['key']], ['Category' => $field['category']], ['Current value' => ConfigCommandSupport::display($value, $field['sensitive'])],
            ['Source' => $source], ['Scope' => 'global'], ['Default' => ConfigCommandSupport::display($field['default'])],
            ['Recommended' => ConfigCommandSupport::display($field['recommended'])], ['Type' => $this->support->typeHint($field)],
            ['Description' => (string) $field['description']], ['Security impact' => (string) $field['impact']],
            ['Depends on' => $field['depends'] === [] ? '—' : implode(', ', $field['depends'])],
            ['Editable in Administration' => $source === 'static' ? 'no (static YAML configuration)' : ($this->support->lock->state()->writable() ? 'yes (administrators)' : 'no (configuration locked)')],
            ['Change with' => 'bin/console solution25:guard25:config:set ' . $field['name'] . ' <value>'],
        );

        return ConfigCommandSupport::OK;
    }
}
