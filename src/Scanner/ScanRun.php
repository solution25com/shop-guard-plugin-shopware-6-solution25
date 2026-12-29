<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

/**
 * What a stage gets for one step: the scan, the mode, its cursor, and a way to report findings.
 */
final class ScanRun
{
    /**
     * @param array<string, mixed> $cursor
     */
    public function __construct(
        public readonly string $scanId,
        public readonly string $mode,
        public readonly array $cursor,
        private readonly string $stage,
        private readonly IssueStore $issueStore,
    ) {
    }

    /**
     * Full depth: full scans and single-check runs (quick scans only look at changed files).
     */
    public function isFull(): bool
    {
        return $this->mode !== ScanService::MODE_QUICK;
    }

    /**
     * @param array<string, mixed> $details never put secrets or guessed passwords in here
     */
    public function report(
        string $type,
        string $severity,
        string $title,
        ?string $subjectType = null,
        ?string $subjectId = null,
        ?string $subjectLabel = null,
        array $details = [],
        string $keySuffix = '',
    ): void {
        $this->issueStore->report($this->scanId, $this->stage, $type, $severity, $title, $subjectType, $subjectId, $subjectLabel, $details, $keySuffix);
    }
}
