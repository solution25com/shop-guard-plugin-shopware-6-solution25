<?php declare(strict_types=1);

namespace Solu1Guard25\Scripts;

use Doctrine\DBAL\Connection;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;
use Solu1Guard25\Monitoring\SecurityState;

final class ScriptInventory
{
    public const STATE_KEY = 'script_inventory';
    public const PAGES = [
        'frontend.home.page' => 'home',
        'frontend.detail.page' => 'product',
        'frontend.checkout.cart.page' => 'cart',
        'frontend.checkout.confirm.page' => 'checkout',
        'frontend.account.login.page' => 'login',
        'frontend.checkout.register.page' => 'register',
    ];
    public const OBSERVE_SECONDS = 600;
    public const REPORT_CHANGED_SECONDS = 900;
    public const REPORT_ALWAYS_SECONDS = 21600;
    private const RETRY_SECONDS = 300;
    private const MAX_URL = 1024;
    private const LOCK = 's25_guard25_script_inventory';

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly SecurityState $state,
        private readonly Connection $connection,
        private readonly Entitlements $entitlements,
    ) {
    }

    public function observeDue(string $page): bool
    {
        $observed = $this->load()['pages'][$page]['observedAt'] ?? null;

        return !\is_int($observed) || time() - $observed >= self::OBSERVE_SECONDS;
    }

    /** @param array{scripts: list<array{src: string, integrity: bool}>, inline: list<string>} $inventory */
    public function record(string $page, string $url, array $inventory): bool
    {
        if (!\in_array($page, self::PAGES, true) || \strlen($url) > self::MAX_URL || preg_match('#^https?://#i', $url) !== 1 || !$this->acquire()) {
            return false;
        }
        try {
            $state = $this->load();
            $state['pages'][$page] = [
                'url' => $url,
                'observedAt' => time(),
                'scripts' => \array_slice($inventory['scripts'], 0, ScriptExtractor::MAX_SCRIPTS),
                'inline' => \array_slice($inventory['inline'], 0, ScriptExtractor::MAX_INLINE),
            ];
            $this->state->set(self::STATE_KEY, $state);

            return true;
        } finally {
            $this->release();
        }
    }

    public function reportDue(): bool
    {
        if (!$this->entitlements->allows(Feature::SCRIPT_MONITORING)) {
            return false;
        }
        $state = $this->load();
        if ($state['pages'] === []) {
            return false;
        }
        if (time() - (int) ($state['lastAttemptAt'] ?? 0) < self::RETRY_SECONDS) {
            return false;
        }
        $since = time() - (int) ($state['lastReportAt'] ?? 0);

        return $since >= self::REPORT_ALWAYS_SECONDS
            || ($since >= self::REPORT_CHANGED_SECONDS && ($state['reportedHash'] ?? null) !== self::fingerprint($state['pages']));
    }

    public function report(): bool
    {
        if (!$this->entitlements->allows(Feature::SCRIPT_MONITORING) || !$this->acquire()) {
            return false;
        }
        try {
            $state = $this->load();
            if ($state['pages'] === []) {
                return false;
            }
            $pages = [];
            foreach ($state['pages'] as $page => $observation) {
                $pages[] = [
                    'page' => $page,
                    'url' => $observation['url'],
                    'observedAt' => gmdate('Y-m-d\TH:i:s\Z', (int) $observation['observedAt']),
                    'scripts' => $observation['scripts'],
                    'inline' => $observation['inline'],
                ];
            }
            $response = $this->cloud->call('/v1/scripts/report', ['pages' => \array_slice($pages, 0, 10)], 5, 5, false);
            $state['lastAttemptAt'] = time();
            if ($response['outcome'] === CloudClient::OK) {
                $state['lastReportAt'] = time();
                $state['reportedHash'] = self::fingerprint($state['pages']);
            }
            $this->state->set(self::STATE_KEY, $state);

            return $response['outcome'] === CloudClient::OK;
        } finally {
            $this->release();
        }
    }

    /** @return array{lastReportAt: ?string, pages: list<array{page: string, observedAt: string, scripts: int, inline: int}>} */
    public function summary(): array
    {
        $state = $this->load();
        $pages = [];
        foreach ($state['pages'] as $page => $observation) {
            $pages[] = [
                'page' => (string) $page,
                'observedAt' => gmdate('Y-m-d\TH:i:s\Z', (int) $observation['observedAt']),
                'scripts' => \count($observation['scripts']),
                'inline' => \count($observation['inline']),
            ];
        }

        return ['lastReportAt' => \is_int($state['lastReportAt'] ?? null) ? gmdate('Y-m-d\TH:i:s\Z', $state['lastReportAt']) : null, 'pages' => $pages];
    }

    /** @return array{pages: array<string, array{url: string, observedAt: int, scripts: list<array{src: string, integrity: bool}>, inline: list<string>}>, lastReportAt?: int, reportedHash?: string, lastAttemptAt?: int} */
    private function load(): array
    {
        try {
            $state = $this->state->get(self::STATE_KEY);
        } catch (\Throwable) {
            $state = null;
        }
        $state = \is_array($state) ? $state : [];
        $pages = [];
        foreach (\is_array($state['pages'] ?? null) ? $state['pages'] : [] as $page => $observation) {
            if (\in_array($page, self::PAGES, true) && \is_array($observation) && \is_string($observation['url'] ?? null) && \is_int($observation['observedAt'] ?? null)
                && \is_array($observation['scripts'] ?? null) && \is_array($observation['inline'] ?? null)) {
                $pages[$page] = $observation;
            }
        }
        $state['pages'] = $pages;

        return $state;
    }

    /** @param array<string, array<string, mixed>> $pages */
    private static function fingerprint(array $pages): string
    {
        ksort($pages);

        return hash('sha256', (string) json_encode(array_map(static fn (array $observation): array => [$observation['scripts'], $observation['inline']], $pages)));
    }

    private function acquire(): bool
    {
        try {
            return (int) $this->connection->fetchOne('SELECT GET_LOCK(:name, 1)', ['name' => self::LOCK]) === 1;
        } catch (\Throwable) {
            return false;
        }
    }

    private function release(): void
    {
        try {
            $this->connection->fetchOne('SELECT RELEASE_LOCK(:name)', ['name' => self::LOCK]);
        } catch (\Throwable) {
        }
    }
}
