<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

/**
 * One stage of the security scan (like Wordfence's scan stages).
 */
interface ScanStageInterface
{
    public static function getName(): string;

    /**
     * Quick scans (hourly) only run the stages that look at changed files.
     */
    public function runsIn(string $mode): bool;

    /**
     * Runs one step. Long stages return StageResult::continue() with a cursor and are called again in a new
     * queue message, so no single message runs into a worker or PHP time limit.
     */
    public function run(ScanRun $run): StageResult;
}
