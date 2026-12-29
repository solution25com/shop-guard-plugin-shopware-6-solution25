<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Solu1Guard25\Cloud\DetectionRules;

final class ProbePatterns
{
    public function __construct(private readonly DetectionRules $rules)
    {
    }

    public function match(string $path, string $userAgent): ?string
    {
        $probes = $this->rules->probes();
        if ($probes === null) {
            return null;
        }
        foreach ($probes['paths'] as $name => $pattern) {
            if (@preg_match($pattern, $path) === 1) {
                return $name;
            }
        }

        return $probes['userAgents'] !== null && $userAgent !== '' && @preg_match($probes['userAgents'], $userAgent) === 1 ? 'attack_tool' : null;
    }
}
