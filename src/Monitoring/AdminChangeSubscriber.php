<?php declare(strict_types=1);

namespace Solu1Guard25\Monitoring;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\DataAbstractionLayer\Event\EntityWriteEvent;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\DeleteCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\InsertCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\UpdateCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\WriteCommand;
use Shopware\Core\Framework\Uuid\Uuid;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Audits users, role assignments and role privileges written through the DAL
 * (Administration, Admin API, sync API, other plugins using repositories).
 * Old values are read before the write; events are emitted only after the
 * transaction committed (EntityWriteEvent::addSuccess). Raw SQL writes that
 * bypass the DAL are outside this integration point.
 */
final class AdminChangeSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private readonly Connection $connection,
        private readonly LoggerInterface $securityLogger,
        private readonly ActorResolver $actors,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [EntityWriteEvent::class => 'onWrite'];
    }

    public function onWrite(EntityWriteEvent $event): void
    {
        $records = [];
        try {
            foreach ($event->getCommandsForEntity('user') as $command) {
                array_push($records, ...$this->userChanges($command));
            }
            foreach ($event->getCommandsForEntity('acl_user_role') as $command) {
                array_push($records, ...$this->roleAssignment($command));
            }
            foreach ($event->getCommandsForEntity('acl_role') as $command) {
                array_push($records, ...$this->roleChanges($command));
            }
            // Integrations and personal access keys authenticate without a second factor.
            foreach ($event->getCommandsForEntity('integration') as $command) {
                array_push($records, ...$this->integrationChanges($command));
            }
            foreach ($event->getCommandsForEntity('integration_role') as $command) {
                array_push($records, ...$this->integrationRole($command));
            }
            foreach ($event->getCommandsForEntity('user_access_key') as $command) {
                array_push($records, ...$this->accessKeyChanges($command));
            }
        } catch (\Throwable) {
            return; // Monitoring must never block the write.
        }
        if ($records === []) {
            return;
        }
        $actor = $this->actors->resolve($event->getContext());
        $event->addSuccess(function () use ($records, $actor): void {
            foreach ($records as $record) {
                $this->securityLogger->info('Administrator account change', array_filter($record + [
                    'actor' => $actor['actor'], 'actor_id' => $actor['actor_id'], 'source' => $actor['source'],
                ], static fn ($v) => $v !== null && $v !== ''));
            }
        });
    }

    /** @return list<array<string, string>> */
    private function userChanges(WriteCommand $command): array
    {
        $id = $command->getPrimaryKey()['id'] ?? null;
        if (!is_string($id)) {
            return [];
        }
        $payload = $command->getPayload();
        if ($command instanceof InsertCommand) {
            $admin = (bool) ($payload['admin'] ?? false);

            return [['event' => 'admin.user_created', 'user_id' => Uuid::fromBytesToHex($id), 'target' => $this->label($payload['username'] ?? null, $payload['email'] ?? null),
                'severity' => $admin ? 'high' : 'medium', 'changes' => $admin ? 'Created with administrator role' : 'Created']];
        }
        $old = $this->connection->fetchAssociative('SELECT username, email, active, admin FROM user WHERE id = :id', ['id' => $id]);
        if ($old === false) {
            return [];
        }
        $base = ['user_id' => Uuid::fromBytesToHex($id), 'target' => $this->label($old['username'], $old['email'])];
        if ($command instanceof DeleteCommand) {
            return [$base + ['event' => 'admin.user_deleted', 'severity' => $old['admin'] ? 'high' : 'medium']];
        }
        if (!$command instanceof UpdateCommand) {
            return [];
        }
        $records = [];
        if (array_key_exists('admin', $payload) && (bool) $payload['admin'] !== (bool) $old['admin']) {
            $records[] = $base + ($payload['admin']
                ? ['event' => 'admin.user_promoted', 'severity' => 'critical', 'changes' => 'Administrator role granted', 'old_value' => 'no', 'new_value' => 'yes']
                : ['event' => 'admin.user_demoted', 'severity' => 'high', 'changes' => 'Administrator role removed', 'old_value' => 'yes', 'new_value' => 'no']);
        }
        if (array_key_exists('active', $payload) && (bool) $payload['active'] !== (bool) $old['active']) {
            $records[] = $base + ['event' => $payload['active'] ? 'admin.user_activated' : 'admin.user_deactivated',
                'severity' => $old['admin'] ? 'high' : 'medium', 'old_value' => $old['active'] ? 'active' : 'inactive', 'new_value' => $payload['active'] ? 'active' : 'inactive'];
        }
        if (array_key_exists('email', $payload) && strtolower((string) $payload['email']) !== strtolower((string) $old['email'])) {
            $records[] = $base + ['event' => 'admin.user_email_changed', 'severity' => 'high',
                'old_value' => self::maskEmail((string) $old['email']), 'new_value' => self::maskEmail((string) $payload['email']),
                '_owner_emails' => [(string) $old['email']]];
        }
        if (array_key_exists('password', $payload)) {
            $records[] = $base + ['event' => 'admin.user_password_changed', 'severity' => $old['admin'] ? 'high' : 'medium'];
        }

        return $records;
    }

    /** @return list<array<string, string>> */
    private function roleAssignment(WriteCommand $command): array
    {
        $pk = $command->getPrimaryKey();
        if (!isset($pk['user_id'], $pk['acl_role_id']) || !($command instanceof InsertCommand || $command instanceof DeleteCommand)) {
            return [];
        }
        $user = $this->connection->fetchAssociative('SELECT username, email FROM user WHERE id = :id', ['id' => $pk['user_id']]);
        $role = $this->connection->fetchOne('SELECT name FROM acl_role WHERE id = :id', ['id' => $pk['acl_role_id']]);

        return [[
            'event' => $command instanceof InsertCommand ? 'admin.role_assigned' : 'admin.role_removed',
            'severity' => $command instanceof InsertCommand ? 'high' : 'medium',
            'user_id' => Uuid::fromBytesToHex($pk['user_id']),
            'target' => $user ? $this->label($user['username'], $user['email']) : Uuid::fromBytesToHex($pk['user_id']),
            'role' => is_string($role) ? $role : Uuid::fromBytesToHex($pk['acl_role_id']),
        ]];
    }

    /** @return list<array<string, string>> */
    private function roleChanges(WriteCommand $command): array
    {
        $id = $command->getPrimaryKey()['id'] ?? null;
        if (!is_string($id)) {
            return [];
        }
        $payload = $command->getPayload();
        if ($command instanceof InsertCommand) {
            $privileges = self::privileges($payload['privileges'] ?? '[]');

            return [['event' => 'admin.role_created', 'severity' => 'medium', 'role' => (string) ($payload['name'] ?? ''), 'count' => (string) count($privileges)]];
        }
        $old = $this->connection->fetchAssociative('SELECT name, privileges FROM acl_role WHERE id = :id', ['id' => $id]);
        if ($old === false) {
            return [];
        }
        if ($command instanceof DeleteCommand) {
            return [['event' => 'admin.role_deleted', 'severity' => 'medium', 'role' => (string) $old['name']]];
        }
        if (!$command instanceof UpdateCommand || !array_key_exists('privileges', $payload)) {
            return [];
        }
        $before = self::privileges((string) $old['privileges']);
        $after = self::privileges($payload['privileges']);
        $added = array_values(array_diff($after, $before));
        $removed = array_values(array_diff($before, $after));
        if ($added === [] && $removed === []) {
            return [];
        }
        $changes = trim(($added ? 'Added: ' . implode(', ', $added) : '') . ($added && $removed ? ' | ' : '') . ($removed ? 'Removed: ' . implode(', ', $removed) : ''));

        return [['event' => 'admin.role_privileges_changed', 'severity' => $added ? 'high' : 'medium', 'role' => (string) $old['name'],
            'changes' => $changes, 'count' => (string) (count($added) + count($removed))]];
    }

    /** @return list<array<string, string>> */
    private function integrationChanges(WriteCommand $command): array
    {
        $id = $command->getPrimaryKey()['id'] ?? null;
        if (!is_string($id)) {
            return [];
        }
        $payload = $command->getPayload();
        if ($command instanceof InsertCommand) {
            $admin = (bool) ($payload['admin'] ?? false);

            return [['event' => 'admin.integration_created', 'target' => (string) ($payload['label'] ?? Uuid::fromBytesToHex($id)),
                'severity' => $admin ? 'critical' : 'high', 'changes' => $admin ? 'Created with administrator rights' : 'Created']];
        }
        $old = $this->connection->fetchAssociative('SELECT label, admin FROM integration WHERE id = :id', ['id' => $id]);
        if ($old === false) {
            return [];
        }
        if ($command instanceof DeleteCommand) {
            return [['event' => 'admin.integration_deleted', 'target' => (string) $old['label'], 'severity' => 'medium']];
        }
        if ($command instanceof UpdateCommand && array_key_exists('admin', $payload) && (bool) $payload['admin'] && !(bool) $old['admin']) {
            return [['event' => 'admin.integration_promoted', 'target' => (string) $old['label'], 'severity' => 'critical',
                'changes' => 'Administrator rights granted', 'old_value' => 'no', 'new_value' => 'yes']];
        }

        return [];
    }

    /** @return list<array<string, string>> */
    private function integrationRole(WriteCommand $command): array
    {
        $pk = $command->getPrimaryKey();
        if (!isset($pk['integration_id'], $pk['acl_role_id']) || !($command instanceof InsertCommand || $command instanceof DeleteCommand)) {
            return [];
        }
        $label = $this->connection->fetchOne('SELECT label FROM integration WHERE id = :id', ['id' => $pk['integration_id']]);
        $role = $this->connection->fetchOne('SELECT name FROM acl_role WHERE id = :id', ['id' => $pk['acl_role_id']]);

        return [[
            'event' => $command instanceof InsertCommand ? 'admin.integration_role_assigned' : 'admin.integration_role_removed',
            'severity' => $command instanceof InsertCommand ? 'high' : 'medium',
            'target' => is_string($label) ? $label : Uuid::fromBytesToHex($pk['integration_id']),
            'role' => is_string($role) ? $role : Uuid::fromBytesToHex($pk['acl_role_id']),
        ]];
    }

    /** @return list<array<string, string>> */
    private function accessKeyChanges(WriteCommand $command): array
    {
        $id = $command->getPrimaryKey()['id'] ?? null;
        if (!is_string($id) || !($command instanceof InsertCommand || $command instanceof DeleteCommand)) {
            return [];
        }
        $userId = $command instanceof InsertCommand
            ? ($command->getPayload()['user_id'] ?? null)
            : $this->connection->fetchOne('SELECT user_id FROM user_access_key WHERE id = :id', ['id' => $id]);
        $user = is_string($userId) ? $this->connection->fetchAssociative('SELECT username, email, admin FROM user WHERE id = :id', ['id' => $userId]) : false;

        // Never log the key itself.
        return [[
            'event' => $command instanceof InsertCommand ? 'admin.access_key_created' : 'admin.access_key_deleted',
            'severity' => $command instanceof InsertCommand ? ($user && $user['admin'] ? 'high' : 'medium') : 'low',
            'user_id' => is_string($userId) ? Uuid::fromBytesToHex($userId) : null,
            'target' => $user ? $this->label($user['username'], $user['email']) : '—',
        ]];
    }

    /** @return list<string> */
    private static function privileges(mixed $json): array
    {
        $list = is_string($json) ? json_decode($json, true) : $json;

        return is_array($list) ? array_values(array_filter(array_map('strval', $list))) : [];
    }

    private function label(mixed $username, mixed $email): string
    {
        return trim((string) $username) . ($email ? ' (' . self::maskEmail((string) $email) . ')' : '');
    }

    public static function maskEmail(string $email): string
    {
        if (!str_contains($email, '@')) {
            return $email === '' ? '' : '***';
        }
        [$local, $domain] = explode('@', $email, 2);

        return mb_substr($local, 0, 1) . str_repeat('*', max(1, min(6, mb_strlen($local) - 1))) . '@' . $domain;
    }
}
