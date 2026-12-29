<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Shopware\Core\Framework\MessageQueue\AsyncMessageInterface;

/**
 * Next unit of scan work. Dispatched to the queue (async scans) or executed in a loop (CLI scans).
 */
final class ScanStep implements AsyncMessageInterface
{
    /**
     * @param array<string, mixed> $cursor
     */
    public function __construct(
        public readonly string $scanId,
        public readonly string $stage,
        public readonly array $cursor = [],
        public readonly int $delaySeconds = 0,
    ) {
    }
}
