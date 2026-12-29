<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

final class StageResult
{
    /**
     * @param array<string, mixed>|null $cursor
     */
    private function __construct(
        public readonly bool $done,
        public readonly ?array $cursor,
        public readonly int $delaySeconds,
        public readonly string $outcome,
        public readonly ?string $note,
        public readonly bool $complete,
    ) {
    }

    /**
     * @param bool $complete true when the stage checked everything in scope, so findings it did not report
     *                       again can be marked resolved
     */
    public static function done(?string $note = null, bool $complete = true): self
    {
        return new self(true, null, 0, 'done', $note, $complete);
    }

    /**
     * @param array<string, mixed> $cursor
     */
    public static function continue(array $cursor, int $delaySeconds = 0): self
    {
        return new self(false, $cursor, $delaySeconds, 'continue', null, false);
    }

    public static function skipped(string $note): self
    {
        return new self(true, null, 0, 'skipped', $note, false);
    }

    public static function failed(string $note): self
    {
        return new self(true, null, 0, 'failed', $note, false);
    }
}
