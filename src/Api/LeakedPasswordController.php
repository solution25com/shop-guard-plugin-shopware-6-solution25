<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Solu1Guard25\Password\PasswordCheckStore;
use Solu1Guard25\Password\PwnedPasswords;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\PlatformRequest;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Self-service for an Administration user whose password was found in data breaches at login: the session is
 * restricted (LeakedPasswordGate) and can only read this status and set a new password. Reached only after the
 * 2FA gate let the session through, so the change needs the second factor when 2FA applies.
 */
#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class LeakedPasswordController
{
    public function __construct(
        private readonly PasswordCheckStore $store,
        private readonly PwnedPasswords $pwnedPasswords,
        private readonly SystemConfigService $config,
        private readonly Connection $connection,
        private readonly EntityRepository $userRepository,
        private readonly LoggerInterface $securityLogger,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/password/leaked', name: 'api.action.s25_guard25.password.leaked', methods: ['GET'])]
    public function status(Context $context): JsonResponse
    {
        $breach = $this->store->adminBreach($this->userId($context));

        return new JsonResponse(['required' => $breach !== null, 'count' => $breach['breach_count'] ?? 0, 'since' => $breach['breached_at'] ?? null],
            200, ['Cache-Control' => 'no-store']);
    }

    #[Route(path: '/api/_action/s25-guard25/password/replace-leaked', name: 'api.action.s25_guard25.password.replace_leaked', methods: ['POST'])]
    public function replace(Request $request, Context $context): JsonResponse
    {
        $userId = $this->userId($context);
        if ($this->store->adminBreach($userId) === null) {
            return $this->error('not_required', 'No password change is required for this account.');
        }
        $newPassword = $request->request->get('newPassword');
        if (!\is_string($newPassword) || $newPassword === '') {
            return $this->error('invalid', 'Enter a new password.');
        }

        $user = $this->connection->fetchAssociative('SELECT `username`, `email`, `password` FROM `user` WHERE `id` = :id', ['id' => Uuid::fromHexToBytes($userId)]);
        if ($user === false) {
            throw new AccessDeniedHttpException();
        }
        if (password_verify($newPassword, (string) $user['password'])) {
            return $this->error('same_password', 'The new password must be different from the leaked one.');
        }

        $min = max(8, $this->config->getInt('core.userPermission.passwordMinLength'));
        if (mb_strlen($newPassword) < $min) {
            return $this->error('policy', \sprintf('The password must have at least %d characters.', $min));
        }
        $count = $this->pwnedPasswords->breachCount($newPassword);
        if ($count !== null && $count > 0) {
            return $this->error('leaked', \sprintf('This password appears %s times in known data breaches. Choose a different password.', number_format($count)), $count);
        }

        $context->scope(Context::SYSTEM_SCOPE, fn (Context $scoped) => $this->userRepository->update([['id' => $userId, 'password' => $newPassword]], $scoped));
        if ($count === 0) {
            $this->store->markClean(PasswordCheckStore::ADMIN, $userId);
        } else {
            $this->store->clearBreached(PasswordCheckStore::ADMIN, [$userId]);
        }
        $this->securityLogger->notice('Leaked Administration password replaced', [
            'event' => 'password.leaked_replaced', 'user_id' => $userId, 'target' => $user['email'] ?: $user['username'], 'client_ip' => $request->getClientIp(),
        ]);

        return new JsonResponse(['changed' => true], 200, ['Cache-Control' => 'no-store']);
    }

    private function userId(Context $context): string
    {
        $source = $context->getSource();
        if (!$source instanceof AdminApiSource || $source->getUserId() === null) {
            throw new AccessDeniedHttpException('Only Administration users can use this endpoint.');
        }

        return $source->getUserId();
    }

    private function error(string $code, string $message, ?int $count = null): JsonResponse
    {
        return new JsonResponse(['error' => $code, 'message' => $message, 'count' => $count], 400, ['Cache-Control' => 'no-store']);
    }
}
