<?php declare(strict_types=1);

namespace Solu1Guard25\Api;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\ConfigLock\ConfigIntegrityService;
use Solu1Guard25\ConfigLock\ConfigLockService;
use Solu1Guard25\ConfigLock\ConfigSchema;
use Solu1Guard25\License\Entitlements;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Security Center configuration (P2.7). Reads need s25_guard25:read; the save route goes through
 * SystemConfigService::setMultiple, so the configuration lock, administrator check, validation, audit and alerts in
 * ValidateSecurityConfiguration apply exactly as for every other write path. The lock itself has no write route.
 */
#[Route(defaults: [PlatformRequest::ATTRIBUTE_ROUTE_SCOPE => ['api']])]
final class ConfigurationController
{
    public function __construct(
        private readonly ConfigSchema $schema,
        private readonly ConfigLockService $lock,
        private readonly ConfigIntegrityService $integrity,
        private readonly SystemConfigService $config,
        private readonly Connection $connection,
        private readonly Entitlements $entitlements,
    ) {
    }

    #[Route(path: '/api/_action/s25-guard25/config-lock', name: 'api.action.s25_guard25.config_lock', defaults: ['_acl' => ['s25_guard25:read']], methods: ['GET'])]
    public function lockStatus(): JsonResponse
    {
        return new JsonResponse(['lock' => $this->lock->state()->toArray(), 'enforced' => $this->lock->enforced(), 'integrity' => $this->integrity->verify(), 'serverTime' => gmdate('Y-m-d H:i:s')],
            200, ['Cache-Control' => 'no-store']);
    }

    #[Route(path: '/api/_action/s25-guard25/configuration', name: 'api.action.s25_guard25.configuration', defaults: ['_acl' => ['s25_guard25:read']], methods: ['GET'])]
    public function read(Context $context): JsonResponse
    {
        return new JsonResponse($this->payload($context), 200, ['Cache-Control' => 'no-store']);
    }

    #[Route(path: '/api/_action/s25-guard25/configuration', name: 'api.action.s25_guard25.configuration_save', defaults: ['_acl' => ['system_config:update']], methods: ['POST'])]
    public function save(Request $request, Context $context): JsonResponse
    {
        $values = $request->request->all('values');
        if ($values === [] || count($values) > 200) {
            throw new BadRequestHttpException('Send the changed settings as {"values": {"name": value}}.');
        }
        $prefixed = [];
        foreach ($values as $name => $value) {
            $field = $this->schema->field((string) $name);
            if ($field === null) {
                throw new BadRequestHttpException('Unknown security setting: ' . $name);
            }
            if ($field['sensitive'] && $value === null) {
                continue; // write-only fields: an empty submit keeps the stored value
            }
            $prefixed[$field['key']] = $value;
        }
        // Lock, administrator check, validation, audit: ValidateSecurityConfiguration (BeforeSystemConfigMultipleChangedEvent).
        $this->config->setMultiple($prefixed);

        return new JsonResponse($this->payload($context), 200, ['Cache-Control' => 'no-store']);
    }

    /** @return array<string, mixed> */
    private function payload(Context $context): array
    {
        $state = $this->lock->state();
        $writable = $state->writable() || !$this->lock->enforced();
        $source = $context->getSource();
        $isAdmin = $source instanceof AdminApiSource && $source->isAdmin();
        $stored = $this->schema->storedValues();
        $values = [];
        foreach ($this->schema->fields() as $name => $field) {
            $values[$name] = $this->schema->effective($name, $stored);
        }
        $categories = [];
        $enabled = 0;
        $disabled = 0;
        foreach ($this->schema->fields() as $name => $field) {
            ['value' => $value, 'source' => $valueSource] = $values[$name];
            $available = $this->available($field);
            $status = $available ? $this->status($field, $value, $values) : 'inactive';
            if ($valueSource === 'default' && $field['type'] === 'bool' && $field['secure'] === true && $status === 'protected') {
                $status = 'warning';
            }
            if ($available && $field['type'] === 'bool' && $field['secure'] === true && !str_starts_with($name, 'notify')) {
                $value ? ++$enabled : ++$disabled;
            }
            $categories[$field['category']][] = $field + [
                'value' => $field['sensitive'] ? null : $value,
                'hasValue' => $value !== null && $value !== '',
                'stored' => $valueSource !== 'default',
                'source' => $valueSource,
                'editable' => $writable && $isAdmin && $valueSource !== 'static',
                'status' => $status,
                'available' => $available,
                'cli' => 'bin/console solution25:guard25:config:set ' . $name . ' ' . $this->cliValue($field, $field['recommended'] ?? $field['default']),
                'cliGet' => 'bin/console solution25:guard25:config:get ' . $name,
            ];
        }
        $ordered = [];
        foreach ([...ConfigSchema::CATEGORIES, 'other'] as $category) {
            if (isset($categories[$category])) {
                $ordered[] = ['id' => $category, 'fields' => $categories[$category]];
            }
        }

        return [
            'lock' => $state->toArray(),
            'lockEnforced' => $this->lock->enforced(),
            'integrity' => $this->integrity->verify(),
            'canEdit' => $writable && $isAdmin,
            'categories' => $ordered,
            'protections' => ['enabled' => $enabled, 'disabled' => $disabled],
            'salesChannelOverrides' => $this->schema->salesChannelOverrides(),
            'pluginVersion' => $this->connection->fetchOne("SELECT version FROM plugin WHERE name = 'Solu1Guard25'") ?: null,
            'serverTime' => gmdate('Y-m-d H:i:s'),
        ];
    }

    /** @param array<string, mixed> $field */
    private function available(array $field): bool
    {
        foreach ($field['features'] as $feature) {
            if (!$this->entitlements->allows((string) $feature)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $field
     * @param array<string, array{value: mixed, source: string}> $values
     */
    private function status(array $field, mixed $value, array $values): string
    {
        foreach ($field['depends'] as $dependency) {
            $dep = $values[$dependency]['value'] ?? null;
            if ($dep === false || $dep === '' || $dep === 'disabled' || $dep === null) {
                return 'inactive';
            }
        }
        if ($field['name'] === 'twoFactorMode') {
            return match ($value) { 'disabled' => 'critical', 'optional' => 'warning', default => 'protected' };
        }
        if ($field['type'] === 'bool' && is_bool($field['secure'])) {
            if ((bool) $value === $field['secure']) {
                return 'protected';
            }

            return in_array($field['name'], ['protectLogin', 'notificationsEnabled', 'blockPersonalApiKeys'], true) ? 'warning' : 'disabled';
        }
        if (is_scalar($field['recommended']) && is_int($field['recommended']) && is_int($value) && in_array($field['secure'], ['higher', 'lower'], true)) {
            $weaker = $field['secure'] === 'higher' ? $value < $field['recommended'] : $value > $field['recommended'];

            return $weaker ? 'warning' : 'protected';
        }

        return 'info';
    }

    private function cliValue(array $field, mixed $value): string
    {
        return match (true) {
            is_bool($value) => $value ? 'true' : 'false',
            is_int($value) => (string) $value,
            $field['type'] === 'bool' => 'true',
            in_array($field['type'], ['text', 'textarea'], true) && (!is_string($value) || str_contains($value, ' ') || $value === '') => '"<value>"',
            default => (string) $value,
        };
    }
}
