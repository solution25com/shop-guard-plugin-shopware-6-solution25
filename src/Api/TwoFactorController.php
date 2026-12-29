<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\PlatformRequest;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\Authentication\TwoFactor\SecretCipher;
use Solu1Guard25\Authentication\TwoFactor\TwoFactorStore;
use Solu1Guard25\Monitoring\ActorResolver;
use Solu1Guard25\Session\SessionService;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Self-service 2FA endpoints act only on the authenticated Administration user.
 * Attempts on code-checking routes are budgeted by VerificationAttemptSubscriber.
 */
#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class TwoFactorController
{
    private const CONFIG = 'Solu1Guard25.config.';

    public function __construct(
        private readonly TwoFactorStore $store,
        private readonly LoggerInterface $logger,
        private readonly RequestStack $requests,
        private readonly SystemConfigService $config,
        private readonly SecretCipher $cipher,
        private readonly ?SessionService $sessions = null,
        private readonly ?ActorResolver $actors = null,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/status', name: 'api.action.s25_guard25.2fa.status', methods: ['GET'])]
    public function status(Context $context): JsonResponse
    {
        $userId = $this->currentUserId($context);
        $required = $this->isRequired($userId);

        return $this->json([
            'enrolled' => $this->store->isEnabled($userId),
            'mode' => $this->mode(),
            'required' => $required,
            'graceDeadline' => $required ? $this->store->graceDeadline($userId) : null,
            'recoveryCodesLeft' => $this->store->recoveryCodesLeft($userId),
        ]);
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/enroll', name: 'api.action.s25_guard25.2fa.enroll', methods: ['POST'])]
    public function enroll(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($context);
        if (!$this->cipher->isConfigured()) {
            return $this->json(['error' => 'encryption_key_missing'], 503);
        }
        $account = $this->store->accountLabel($userId) ?? $userId;

        $issuer = 'Shopware ' . preg_replace('/[^A-Za-z0-9.-]/', '', $request->getHost());

        return $this->json($this->store->beginEnrollment($userId, $account, $this->now(), $issuer), 201);
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/confirm', name: 'api.action.s25_guard25.2fa.confirm', methods: ['POST'])]
    public function confirm(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($context);
        $code = $request->request->get('code');
        $token = $this->bearer($request);
        if (!is_string($code) || $token === null) {
            return $this->json(['error' => 'invalid_code'], 400);
        }

        $codes = $this->store->confirmEnrollment($userId, $code, $this->now(), $token, $this->refreshToken($request), $this->sessionSeconds());
        if ($codes === null) {
            $this->audit('two_factor.enrollment_failed', $userId);

            return $this->json(['error' => 'invalid_or_expired_enrollment'], 400);
        }

        $this->audit('two_factor.enrolled', $userId, 'totp');

        return $this->json(['recoveryCodes' => $codes]);
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/verify', name: 'api.action.s25_guard25.2fa.verify', methods: ['POST'])]
    public function verify(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($context);
        $code = $request->request->get('code');
        $token = $this->bearer($request);
        if (!is_string($code) || $token === null) {
            return $this->json(['error' => 'invalid_code'], 400);
        }

        $now = $this->now();
        $method = 'totp';
        $verified = $this->store->verifyCode($userId, $code, $now);
        if (!$verified && $this->store->consumeRecoveryCode($userId, $code)) {
            $verified = true;
            $method = 'recovery_code';
        }
        if (!$verified) {
            $this->audit('two_factor.verification_failed', $userId);

            return $this->json(['error' => 'invalid_code'], 400);
        }

        $this->store->rememberVerifiedToken($token, $userId, $now, $this->refreshToken($request), $this->sessionSeconds());
        $this->audit($method === 'totp' ? 'two_factor.verified' : 'two_factor.recovery_used', $userId, $method,
            count: $method === 'totp' ? null : $this->store->recoveryCodesLeft($userId));

        return $this->json(['verified' => true, 'recoveryCodesLeft' => $this->store->recoveryCodesLeft($userId)]);
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/transfer', name: 'api.action.s25_guard25.2fa.transfer', methods: ['POST'])]
    public function transfer(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($context);
        $newToken = $this->bearer($request);
        $verifiedToken = $request->request->get('verifiedToken');
        if ($newToken === null || !is_string($verifiedToken) || $verifiedToken === '' || strlen($verifiedToken) > 8192) {
            return $this->json(['error' => 'invalid_request'], 400);
        }
        if (!$this->store->transferTrust($verifiedToken, $newToken, $userId, $this->now())) {
            return $this->json(['error' => 'source_not_verified'], 403);
        }

        return $this->json(['transferred' => true]);
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/recovery-codes', name: 'api.action.s25_guard25.2fa.recovery_codes', methods: ['POST'])]
    public function regenerateRecoveryCodes(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($context);
        if (!$this->reauthenticate($userId, $request)) {
            return $this->json(['error' => 'reauthentication_required'], 403);
        }
        $codes = $this->store->regenerateRecoveryCodes($userId);
        $this->audit('two_factor.recovery_regenerated', $userId, 'totp');

        return $this->json(['recoveryCodes' => $codes]);
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/disable', name: 'api.action.s25_guard25.2fa.disable', methods: ['POST'])]
    public function disable(Request $request, Context $context): JsonResponse
    {
        $userId = $this->currentUserId($context);
        if ($this->isRequired($userId)) {
            return $this->json(['error' => 'policy_requires_two_factor'], 403);
        }
        if (!$this->reauthenticate($userId, $request)) {
            return $this->json(['error' => 'reauthentication_required'], 403);
        }
        $this->store->disable($userId);
        $this->audit('two_factor.disabled', $userId, 'totp');
        $this->endOtherSessions($userId, $this->bearer($request), 'two-factor disabled', $context);

        return $this->json(['disabled' => true]);
    }

    #[Route(path: '/api/_action/s25-guard25/2fa/reset/{userId}', name: 'api.action.s25_guard25.2fa.reset', methods: ['POST'], defaults: ['_acl' => ['user:update']])]
    public function reset(string $userId, Request $request, Context $context): JsonResponse
    {
        $actor = $this->currentUserId($context);
        if (!Uuid::isValid($userId)) {
            throw new BadRequestHttpException('Invalid user identifier');
        }
        $userId = strtolower($userId);
        $target = $this->store->userFlags($userId);
        if ($target === null) {
            throw new NotFoundHttpException('User not found');
        }
        $source = $context->getSource();
        if ($target['admin'] && !($source instanceof AdminApiSource && $source->isAdmin())) {
            $this->audit('two_factor.admin_reset_denied', $userId, null, $actor);

            return $this->json(['error' => 'insufficient_privileges'], 403);
        }
        if (!$this->reauthenticate($actor, $request)) {
            return $this->json(['error' => 'reauthentication_required'], 403);
        }
        $this->store->disable($userId);
        $this->audit('two_factor.admin_reset', $userId, null, $actor);
        $this->endOtherSessions($userId, $actor === $userId ? $this->bearer($request) : null, 'two-factor reset', $context);

        return $this->json(['reset' => true]);
    }

    private function endOtherSessions(string $userId, ?string $keepToken, string $reason, Context $context): void
    {
        if ($this->sessions === null || $this->actors === null) {
            return;
        }
        $this->sessions->endAfterCredentialChange($userId, $reason, $keepToken, $this->actors->resolve($context), $this->requests->getCurrentRequest()?->getClientIp());
    }

    private function reauthenticate(string $userId, Request $request): bool
    {
        $code = $request->request->get('code');

        return is_string($code) && $this->store->verifyCode($userId, $code, $this->now());
    }

    private function currentUserId(Context $context): string
    {
        $source = $context->getSource();
        if (!$source instanceof AdminApiSource || $source->getUserId() === null || $source->getIntegrationId() !== null
            || $this->requests->getCurrentRequest()?->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_CLIENT_ID) !== 'administration') {
            throw new AccessDeniedHttpException();
        }

        return $source->getUserId();
    }

    private function mode(): string
    {
        return $this->config->getString(self::CONFIG . 'twoFactorMode') ?: 'disabled';
    }

    private function isRequired(string $userId): bool
    {
        return match ($this->mode()) {
            'required' => true,
            'required_admins' => $this->store->isAdministrator($userId),
            default => false,
        };
    }

    private function sessionSeconds(): int
    {
        $hours = $this->config->getInt(self::CONFIG . 'twoFactorSessionHours') ?: 12;

        return max(1, min(168, $hours)) * 3600;
    }

    private function bearer(Request $request): ?string
    {
        return preg_match('/^Bearer\s+(\S+)$/i', (string) $request->headers->get('Authorization', ''), $m) ? $m[1] : null;
    }

    private function refreshToken(Request $request): ?string
    {
        $value = $request->request->get('refreshToken');

        return is_string($value) && $value !== '' && strlen($value) < 8192 ? $value : null;
    }

    private function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }

    private function audit(string $event, string $userId, ?string $method = null, ?string $actor = null, ?int $count = null): void
    {
        $this->logger->info('Solu1Guard25 security event', array_filter([
            'event' => $event,
            'user_id' => $userId,
            'actor_id' => $actor,
            'method' => $method,
            'count' => $count === null ? null : (string) $count,
            'client_ip' => $this->requests->getCurrentRequest()?->getClientIp(),
        ], static fn ($v) => $v !== null));
    }

    private function json(array $data, int $status = 200): JsonResponse
    {
        return new JsonResponse($data, $status, ['Cache-Control' => 'no-store']);
    }
}
