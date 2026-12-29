<?php declare(strict_types=1);

namespace Solu1Guard25\Audit;

use Symfony\Contracts\EventDispatcher\Event;

/** Dispatched after a security event was written. Context is already sanitized. */
final class SecurityEventRecorded extends Event
{
    /**
     * @param array<string, string> $context   persisted, sanitized fields
     * @param array<string, mixed>  $transient values for alert routing only (e.g. the previous email
     *                                         address of an account); never persisted or logged
     */
    public function __construct(
        public readonly string $event,
        public readonly string $level,
        public readonly array $context,
        public readonly ?int $auditId,
        public readonly array $transient = [],
    ) {
    }
}
