<?php declare(strict_types=1);

namespace Solu1Guard25\Command;

use Solu1Guard25\Scanner\FileBaseline;
use Solu1Guard25\Scanner\IssueStore;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * After a deployment or `composer update`, accept the new state of the code so it is no longer reported.
 */
#[AsCommand(name: 's25:guard25:scan:accept-files', description: 'Accepts reviewed file changes as the new known-good state (all, or one directory)', aliases: ['solution25:guard25:scan:accept-files'])]
final class AcceptFileChangesCommand extends Command
{
    public function __construct(
        private readonly FileBaseline $baseline,
        private readonly IssueStore $issueStore,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('directory', InputArgument::OPTIONAL, 'Only accept files under this directory (relative to the project root), e.g. vendor/shopware');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $directory = (string) ($input->getArgument('directory') ?? '');

        if ($directory !== '') {
            $this->baseline->acceptDirectory($directory);
            $io->success(\sprintf('Files under %s are accepted. The next scan reports anything left.', $directory));

            return self::SUCCESS;
        }

        $this->baseline->acceptAll();
        $this->issueStore->resolveByTypes(['file_new', 'file_changed', 'file_deleted']);
        $io->success('All current file changes are accepted.');

        return self::SUCCESS;
    }
}
