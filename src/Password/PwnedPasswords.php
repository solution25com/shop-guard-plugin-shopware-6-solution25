<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Psr\Log\LoggerInterface;
use Solu1Guard25\Cloud\CloudClient;

final class PwnedPasswords
{
    public function __construct(
        private readonly CloudClient $cloud,
        private readonly LoggerInterface $logger,
    ) {
    }

    public function breachCount(#[\SensitiveParameter] string $password): ?int
    {
        $hash = strtoupper(sha1($password));
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);

        $response = $this->cloud->call('/v1/passwords/range', ['prefix' => $prefix], 3, 5, false);
        $suffixes = $response['body']['suffixes'] ?? null;
        if ($response['outcome'] !== CloudClient::OK || !\is_string($suffixes)) {
            $this->logger->warning('The guard25 leaked-password service could not be reached.', ['outcome' => $response['outcome'], 'status' => $response['status']]);

            return null;
        }

        foreach (explode("\n", $suffixes) as $line) {
            [$candidate, $count] = array_pad(explode(':', trim($line)), 2, '0');
            if (hash_equals($suffix, strtoupper($candidate))) {
                return (int) $count;
            }
        }

        return 0;
    }
}
