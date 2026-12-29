<?php declare(strict_types=1);

namespace Solu1Guard25\Monitoring;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\PlatformRequest;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Who performed an action and through which channel. Never invents a user:
 * CLI and automated work are reported as such, everything else as "Unknown".
 */
final class ActorResolver
{
    public function __construct(
        private readonly RequestStack $requests,
        private readonly Connection $connection,
    ) {
    }

    /** @return array{actor: string, actor_id: ?string, source: string} */
    public function resolve(?Context $context = null): array
    {
        $request = $this->requests->getMainRequest();
        $context ??= $request?->attributes->get(PlatformRequest::ATTRIBUTE_CONTEXT_OBJECT);
        $source = $context instanceof Context ? $context->getSource() : null;

        if ($source instanceof AdminApiSource && $source->getUserId() !== null) {
            $row = $this->connection->fetchAssociative('SELECT username, email FROM user WHERE id = :id', ['id' => Uuid::fromHexToBytes($source->getUserId())]);
            $clientId = $request?->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_CLIENT_ID);

            return [
                'actor' => $row ? ($row['email'] ?: $row['username']) : 'Unknown user ' . $source->getUserId(),
                'actor_id' => $source->getUserId(),
                'source' => $clientId === 'administration' ? 'Administration' : 'Admin API',
            ];
        }
        if ($source instanceof AdminApiSource && $source->getIntegrationId() !== null) {
            $label = $this->connection->fetchOne('SELECT label FROM integration WHERE id = :id', ['id' => Uuid::fromHexToBytes($source->getIntegrationId())]);

            return ['actor' => 'Integration: ' . (is_string($label) ? $label : $source->getIntegrationId()), 'actor_id' => null, 'source' => 'Admin API'];
        }
        if ($request === null && \PHP_SAPI === 'cli') {
            return ['actor' => 'CLI / deployment (no Administration user)', 'actor_id' => null, 'source' => 'CLI'];
        }

        return ['actor' => 'Unknown', 'actor_id' => null, 'source' => $request === null ? 'System' : 'Unknown'];
    }
}
