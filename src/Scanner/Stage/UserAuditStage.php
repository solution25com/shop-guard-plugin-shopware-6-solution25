<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner\Stage;

use Solu1Guard25\Scanner\CredentialHygieneService;
use Solu1Guard25\Scanner\ScanRun;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\ScanStageInterface;
use Solu1Guard25\Scanner\StageResult;

/**
 * API access that attackers look for: integrations with administrator rights (they authenticate without 2FA)
 * and forgotten integrations or personal keys. Uses the credential hygiene review, so the scan and the weekly
 * review report the same items with the same thresholds (credentialUnusedDays, credentialMaxAgeDays).
 */
final class UserAuditStage implements ScanStageInterface
{
    public function __construct(private readonly CredentialHygieneService $credentials)
    {
    }

    public static function getName(): string
    {
        return 'users';
    }

    public function runsIn(string $mode): bool
    {
        return $mode === ScanService::MODE_FULL;
    }

    public function run(ScanRun $run): StageResult
    {
        $review = $this->credentials->review();
        foreach ($review['items'] as $item) {
            $reasons = array_values(array_map('strval', (array) ($item['reasons'] ?? [])));
            $isIntegration = ($item['type'] ?? '') === 'integration';
            $subjectType = $isIntegration ? 'integration' : 'access_key';
            $id = (string) ($item['id'] ?? '');
            $label = (string) ($item['name'] ?? $id);

            if ($isIntegration && \in_array('administrator rights', $reasons, true)) {
                $run->report('integration_full_admin', 'medium', 'API integration with administrator rights (it authenticates without 2FA; prefer a role with only the needed permissions)',
                    $subjectType, $id, $label);
                $reasons = array_values(array_diff($reasons, ['administrator rights']));
            }
            if ($reasons !== []) {
                $run->report($isIntegration ? 'integration_review' : 'access_key_review', 'low',
                    \sprintf('%s needs review: %s', $isIntegration ? 'API integration' : 'Personal API key', implode(', ', $reasons)),
                    $subjectType, $id, $label, ['reasons' => $reasons]);
            }
        }

        return StageResult::done(\sprintf('%d API credentials need review', \count($review['items'])));
    }
}
