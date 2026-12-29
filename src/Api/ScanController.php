<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Psr\Log\LoggerInterface;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Scanner\FileBaseline;
use Solu1Guard25\Scanner\IssueStore;
use Solu1Guard25\Scanner\ScanService;
use Solu1Guard25\Scanner\ScanSettings;
use Solu1Guard25\Scanner\CloudThreatLog;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Attribute\Route;

#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class ScanController
{
    private const FILE_CHANGE_TYPES = ['file_new', 'file_changed', 'file_deleted'];
    private const STATUSES = [IssueStore::STATUS_OPEN, IssueStore::STATUS_IGNORED, IssueStore::STATUS_RESOLVED];

    public function __construct(
        private readonly ScanService $scans,
        private readonly IssueStore $issues,
        private readonly FileBaseline $baseline,
        private readonly CloudThreatLog $cloudLog,
        private readonly ScanSettings $settings,
        private readonly ActorResolver $actors,
        private readonly LoggerInterface $securityLogger,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/scan/status', name: 'api.action.s25_guard25.scan.status', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function status(): JsonResponse
    {
        return new JsonResponse([
            'scan' => $this->scans->getLatestScan(),
            'openCounts' => $this->issues->openCounts(),
            'statusCounts' => $this->issues->statusCounts(),
            'openFileChanges' => $this->issues->countOpen(self::FILE_CHANGE_TYPES),
            'automatic' => $this->settings->isAutomaticScanEnabled(),
            'stageAvailability' => array_combine(ScanService::STAGE_ORDER, array_map($this->scans->stageAllowed(...), ScanService::STAGE_ORDER)),
        ]);
    }

    #[Route(path: '/api/_action/s25-guard25/scan/issues', name: 'api.action.s25_guard25.scan.issues', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function issues(Request $request): JsonResponse
    {
        $status = (string) $request->query->get('status', IssueStore::STATUS_OPEN);
        $statuses = $status === 'active' ? [IssueStore::STATUS_OPEN, IssueStore::STATUS_IGNORED] : [$status];
        if (array_diff($statuses, self::STATUSES) !== []) {
            throw new BadRequestHttpException('Unknown status');
        }
        $severity = $request->query->get('severity');
        $severity = \is_string($severity) && isset(IssueStore::SEVERITY_RANK[$severity]) ? $severity : null;
        $stage = $request->query->get('stage');
        $stage = \is_string($stage) && ScanService::isStage($stage) ? $stage : null;

        return new JsonResponse($this->issues->list($statuses, $severity, $stage, $request->query->getInt('page', 1), $request->query->getInt('limit', 25)));
    }

    #[Route(path: '/api/_action/s25-guard25/scan/cloud-log', name: 'api.action.s25_guard25.scan.cloud_log', methods: ['GET'], defaults: ['_acl' => ['s25_guard25:read']])]
    public function cloudLog(): JsonResponse
    {
        return new JsonResponse([
            'lookupsToday' => $this->cloudLog->lookupsToday(),
            'lookups' => $this->cloudLog->recent(200),
        ]);
    }

    #[Route(path: '/api/_action/s25-guard25/scan/start', name: 'api.action.s25_guard25.scan.start', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function start(Request $request, Context $context): JsonResponse
    {
        $mode = $request->request->get('mode') === ScanService::MODE_QUICK ? ScanService::MODE_QUICK : ScanService::MODE_FULL;
        $stage = $request->request->get('stage');
        $stage = \is_string($stage) && ScanService::isStage($stage) ? $stage : null;
        $source = $context->getSource();

        $result = $this->scans->start($mode, 'manual', $source instanceof AdminApiSource ? $source->getUserId() : null, $stage);
        if ($result['firstStep'] !== null) {
            $this->scans->dispatch($result['firstStep']);
            $this->securityLogger->info('Security scan started', ['event' => 'scan.started', 'actor' => $this->actors->resolve($context)['actor'],
                'method' => $stage ?? $mode]);
        }

        return new JsonResponse(['id' => $result['id'], 'alreadyRunning' => $result['alreadyRunning']]);
    }

    #[Route(path: '/api/_action/s25-guard25/scan/issue/{issueId}/{action}', name: 'api.action.s25_guard25.scan.issue_action', methods: ['POST'],
        requirements: ['issueId' => '[0-9a-f]{32}', 'action' => 'ignore|reopen|accept'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function issueAction(string $issueId, string $action, Context $context): JsonResponse
    {
        $issue = $this->issues->find($issueId) ?? throw new NotFoundHttpException('Finding not found');
        $isFileChange = \in_array($issue['type'], self::FILE_CHANGE_TYPES, true);

        if ($action === 'accept') {
            // Accepting makes the current file the reviewed state; any later change is reported again.
            if (!$isFileChange || $issue['subject_id'] === null) {
                throw new BadRequestHttpException('Only file changes can be accepted.');
            }
            $this->baseline->accept($issue['subject_id']);
            $this->issues->setStatus($issueId, IssueStore::STATUS_RESOLVED);
        } elseif ($action === 'ignore' && $isFileChange) {
            // An ignored file finding would stay ignored through later edits of the same file.
            throw new BadRequestHttpException('File changes are accepted, not ignored.');
        } else {
            $this->issues->setStatus($issueId, $action === 'ignore' ? IssueStore::STATUS_IGNORED : IssueStore::STATUS_OPEN);
        }

        $this->securityLogger->info('Security scan finding changed', ['event' => 'scan.finding_' . ['accept' => 'accepted', 'ignore' => 'ignored', 'reopen' => 'reopened'][$action],
            'actor' => $this->actors->resolve($context)['actor'], 'target' => mb_substr((string) ($issue['subject_label'] ?? $issue['type']), 0, 255),
            'result' => $issue['type']]);

        return new JsonResponse(['status' => $action === 'ignore' ? IssueStore::STATUS_IGNORED : ($action === 'accept' ? IssueStore::STATUS_RESOLVED : IssueStore::STATUS_OPEN)]);
    }

    #[Route(path: '/api/_action/s25-guard25/scan/accept-file-changes', name: 'api.action.s25_guard25.scan.accept_file_changes', methods: ['POST'], defaults: ['_acl' => ['s25_guard25:update']])]
    public function acceptAllFileChanges(Context $context): JsonResponse
    {
        $count = $this->issues->countOpen(self::FILE_CHANGE_TYPES);
        $this->baseline->acceptAll();
        $this->issues->resolveByTypes(self::FILE_CHANGE_TYPES);
        $this->securityLogger->notice('All file changes accepted', ['event' => 'scan.file_changes_accepted', 'actor' => $this->actors->resolve($context)['actor'], 'count' => (string) $count]);

        return new JsonResponse(['accepted' => $count]);
    }
}
