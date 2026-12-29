<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Psr\Log\LoggerInterface;
use Solu1Guard25\Cloud\CloudClient;
use Solu1Guard25\Monitoring\SecurityState;

final class AdvisoryChecker
{
    public const STATE_LAST_CHECK = 'advisories_last_check';
    private const MAX_PACKAGES = 3000;
    private const SEVERITIES = ['critical', 'high', 'medium', 'low'];

    public function __construct(
        private readonly CloudClient $cloud,
        private readonly SecurityState $state,
        private readonly LoggerInterface $securityLogger,
        private readonly string $projectDir,
    ) {
    }

    /** @return array<string, string> */
    public function installedPackages(?string $lockFile = null): array
    {
        $lock = json_decode((string) @file_get_contents($lockFile ?? $this->projectDir . '/composer.lock'), true);
        if (!\is_array($lock)) {
            throw new \RuntimeException('composer.lock not readable');
        }
        $packages = [];
        foreach (array_merge($lock['packages'] ?? [], $lock['packages-dev'] ?? []) as $package) {
            $name = strtolower((string) ($package['name'] ?? ''));
            $version = ltrim((string) ($package['version'] ?? ''), 'v');
            if (preg_match('#^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$#', $name) === 1 && $version !== ''
                && \strlen($version) <= 64 && !str_starts_with($version, 'dev-')) {
                $packages[$name] = $version;
            }
        }

        return \array_slice($packages, 0, self::MAX_PACKAGES, true);
    }

    /**
     * @param array<string, string> $installed
     *
     * @return list<array{package: string, version: string, id: string, title: string, cve: ?string, link: ?string, severity: ?string}>
     */
    public function findAffected(array $installed): array
    {
        if ($installed === []) {
            return [];
        }
        $packages = [];
        foreach ($installed as $name => $version) {
            $packages[] = ['name' => $name, 'version' => $version];
        }
        $response = $this->cloud->call('/v1/vulnerabilities/check', ['packages' => $packages], 20, 60);
        if ($response['outcome'] !== CloudClient::OK || !\is_array($response['body']['affected'] ?? null)) {
            throw new \RuntimeException(match ($response['outcome']) {
                CloudClient::UNLICENSED => 'guard25 license inactive',
                CloudClient::NOT_IN_PLAN => 'Vulnerability alerts are not in your plan',
                CloudClient::RATE_LIMITED => 'Too many checks; retry later',
                default => 'guard25 service unreachable',
            });
        }

        $affected = [];
        foreach ($response['body']['affected'] as $advisory) {
            if (!\is_array($advisory) || !\is_string($advisory['package'] ?? null) || !isset($installed[$advisory['package']])
                || !\is_string($advisory['advisoryId'] ?? null) || $advisory['advisoryId'] === '') {
                continue;
            }
            $link = \is_string($advisory['link'] ?? null) && preg_match('#^https?://#', $advisory['link']) === 1 ? mb_substr($advisory['link'], 0, 500) : null;
            $affected[] = [
                'package' => $advisory['package'],
                'version' => $installed[$advisory['package']],
                'id' => mb_substr($advisory['advisoryId'], 0, 100),
                'title' => mb_substr(\is_string($advisory['title'] ?? null) ? $advisory['title'] : 'Security advisory', 0, 255),
                'cve' => \is_string($advisory['cve'] ?? null) ? mb_substr($advisory['cve'], 0, 40) : null,
                'link' => $link,
                'severity' => \in_array($advisory['severity'] ?? null, self::SEVERITIES, true) ? $advisory['severity'] : null,
            ];
        }

        return $affected;
    }

    /** @return array{checkedAt: string, affected: int, new: int, items: list<string>} */
    public function check(): array
    {
        $affected = $this->findAffected($this->installedPackages());
        $known = (array) ($this->state->get('advisories_known') ?? []);
        $new = array_values(array_filter($affected, static fn (array $a) => !\in_array($a['id'], $known, true)));
        $result = ['checkedAt' => gmdate('Y-m-d H:i:s'), 'affected' => \count($affected), 'new' => \count($new),
            'items' => array_map(static fn (array $a) => $a['package'] . ' ' . $a['version'] . ': ' . $a['title'] . ($a['cve'] ? ' (' . $a['cve'] . ')' : ''), \array_slice($affected, 0, 50))];
        $this->state->set(self::STATE_LAST_CHECK, $result);
        $this->state->set('advisories_known', array_values(array_unique(array_merge($known, array_column($affected, 'id')))));
        if ($new !== []) {
            $core = array_filter($new, static fn (array $a) => str_starts_with($a['package'], 'shopware/'));
            $this->securityLogger->warning('Security advisories affect installed packages', [
                'event' => 'update.security_advisory',
                'count' => (string) \count($new),
                'severity' => $core !== [] ? 'critical' : 'high',
                'changes' => implode(' | ', array_map(static fn (array $a) => $a['package'] . ' ' . $a['version'] . ': ' . $a['title']
                    . ($a['cve'] ? ' (' . $a['cve'] . ')' : '') . ($a['link'] ? ' ' . $a['link'] : ''), \array_slice($new, 0, 20))),
            ]);
        }

        return $result;
    }
}
