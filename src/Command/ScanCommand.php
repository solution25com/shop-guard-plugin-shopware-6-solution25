<?php declare(strict_types=1);

namespace Solu1Guard25\Command;

use Solu1Guard25\Scanner\IssueStore;
use Solu1Guard25\Scanner\ScanService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 's25:guard25:scan', description: 'Runs the security scan (full by default; --quick for changed files, --only=<check> for one check)', aliases: ['solution25:guard25:scan'])]
final class ScanCommand extends Command
{
    public function __construct(
        private readonly ScanService $scanService,
        private readonly IssueStore $issueStore,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('quick', null, InputOption::VALUE_NONE, 'Only check changed files (what the hourly scan does)')
            ->addOption('only', null, InputOption::VALUE_REQUIRED, 'Run one check only: ' . implode(', ', ScanService::STAGE_ORDER))
            ->addOption('async', null, InputOption::VALUE_NONE, 'Queue the scan for the background workers instead of running it here');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $only = $input->getOption('only');
        if ($only !== null && !ScanService::isStage((string) $only)) {
            $io->error(\sprintf('Unknown check "%s". Use one of: %s', $only, implode(', ', ScanService::STAGE_ORDER)));

            return self::INVALID;
        }

        $result = $this->scanService->start(
            $input->getOption('quick') ? ScanService::MODE_QUICK : ScanService::MODE_FULL,
            'cli',
            null,
            $only !== null ? (string) $only : null
        );

        if ($result['alreadyRunning']) {
            $io->warning('A scan is already running.');

            return self::SUCCESS;
        }

        if ($input->getOption('async')) {
            if ($result['firstStep'] !== null) {
                $this->scanService->dispatch($result['firstStep']);
            }
            $io->success('Scan queued. Follow it in the Security Center > Security scan.');

            return self::SUCCESS;
        }

        $step = $result['firstStep'];
        $current = null;
        while ($step !== null) {
            if ($step->stage !== $current) {
                $current = $step->stage;
                $io->writeln(\sprintf('<info>›</info> %s', $current));
            }
            if ($step->delaySeconds > 0) {
                $io->writeln(\sprintf('  waiting %ds (API rate limit)', $step->delaySeconds));
                sleep($step->delaySeconds);
            }
            $step = $this->scanService->execute($step);
        }

        $scan = $this->scanService->getLatestScan();
        $rows = [];
        foreach ((array) ($scan['stages'] ?? []) as $name => $stage) {
            $rows[] = [$name, $stage['status'] . (($stage['carried'] ?? false) ? ' (last scan)' : ''), $stage['issues'] ?? 0, $stage['note'] ?? ''];
        }
        $io->table(['Stage', 'Result', 'Issues', 'Note'], $rows);

        $counts = $this->issueStore->openCounts();
        $io->writeln(\sprintf('Open issues: %d critical, %d high, %d medium, %d low', $counts['critical'], $counts['high'], $counts['medium'], $counts['low']));

        return $counts['critical'] > 0 ? self::FAILURE : self::SUCCESS;
    }
}
