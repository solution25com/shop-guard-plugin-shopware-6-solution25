<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

/** A security alert to be mailed. Facts are label => value pairs, rendered escaped. */
final class Alert
{
    public const SEVERITIES = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];

    /** @param array<string, string> $facts */
    public function __construct(
        public readonly string $type,
        public readonly string $severity,
        public readonly string $title,
        public readonly string $eventLabel,
        public readonly array $facts,
        public readonly string $recommendation,
        public readonly string $dedupScope,
        public readonly ?int $auditId = null,
        /** Feature 4: the affected account owner(s), notified in addition to administrators. */
        public readonly array $ownerEmails = [],
    ) {
        if (!isset(self::SEVERITIES[$severity])) {
            throw new \InvalidArgumentException('Unknown severity ' . $severity);
        }
    }
}
