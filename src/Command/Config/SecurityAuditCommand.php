<?php declare(strict_types=1);

namespace Solu1Guard25\Command\Config;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 'solution25:guard25:audit', description: 'Show recent security audit events', aliases: ['s25:guard25:audit'])]
final class SecurityAuditCommand extends Command
{
    public function __construct(private readonly ConfigCommandSupport $support)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Number of events (1-1000)', '50')
            ->addOption('event', null, InputOption::VALUE_REQUIRED, 'Event name prefix, e.g. config_lock. or configuration.')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Machine-readable output');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $limit = max(1, min(1000, (int) $input->getOption('limit')));
        $prefix = (string) ($input->getOption('event') ?? '');
        $rows = $this->support->connection->fetchAllAssociative(
            'SELECT id, occurred_at, event, context FROM s25_guard25_audit' . ($prefix !== '' ? ' WHERE event LIKE :p' : '') . ' ORDER BY id DESC LIMIT ' . $limit,
            $prefix !== '' ? ['p' => addcslashes($prefix, '%_') . '%'] : []
        );
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode(array_map(static fn (array $r) => ['context' => json_decode((string) $r['context'], true)] + $r, $rows), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return ConfigCommandSupport::OK;
        }
        (new SymfonyStyle($input, $output))->table(['ID', 'Time (UTC)', 'Event', 'Details'], array_map(static function (array $r): array {
            $context = json_decode((string) $r['context'], true) ?: [];

            return [$r['id'], substr((string) $r['occurred_at'], 0, 19), $r['event'], mb_substr(implode(' · ', array_map(static fn ($k, $v) => $k . ': ' . $v, array_keys($context), $context)), 0, 160)];
        }, $rows));

        return ConfigCommandSupport::OK;
    }
}
