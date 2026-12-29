<?php declare(strict_types=1);

namespace Solu1Guard25\Command\Config;

use Psr\Log\LoggerInterface;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Solu1Guard25\ConfigLock\ConfigIntegrityService;
use Solu1Guard25\ConfigLock\ConfigLockService;
use Solu1Guard25\ConfigLock\ConfigLockState;
use Solu1Guard25\ConfigLock\ConfigSchema;
use Solu1Guard25\Configuration\ValidateSecurityConfiguration;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

/** Shared services and helpers of the configuration commands (one service, injected into each command). */
final class ConfigCommandSupport
{
    public const OK = 0;
    public const INVALID = 1;
    public const ABORTED = 2;

    public function __construct(
        public readonly ConfigLockService $lock,
        public readonly ConfigSchema $schema,
        public readonly SystemConfigService $config,
        public readonly ValidateSecurityConfiguration $validator,
        public readonly ConfigIntegrityService $integrity,
        public readonly LoggerInterface $securityLogger,
        public readonly \Doctrine\DBAL\Connection $connection,
    ) {
    }

    /**
     * Applies values as one trusted, all-or-nothing change (validation runs in ValidateSecurityConfiguration before any
     * row is written; the transaction additionally covers the write itself).
     *
     * @param array<string, mixed> $values name => value (null = reset to default)
     */
    public function apply(array $values): void
    {
        $prefixed = [];
        foreach ($values as $name => $value) {
            $prefixed[ConfigSchema::PREFIX . $name] = $value;
        }
        $this->lock->runTrusted(function () use ($prefixed): void {
            $this->connection->transactional(fn () => $this->config->setMultiple($prefixed));
        });
    }

    /** Validates one value; returns an error message or null. */
    public function validationError(string $name, mixed $value): ?string
    {
        $field = $this->schema->field($name);
        if ($field === null) {
            return 'Unknown setting "' . $name . '". Run solution25:guard25:config:list.';
        }
        if ($value === null) {
            return 'Value "' . $name . '" has the wrong format; expected ' . $this->typeHint($field) . '.';
        }

        return $this->validator->isValid($name, $value) ? null : 'Invalid value for "' . $name . '"; expected ' . $this->typeHint($field) . '.';
    }

    /** @param array<string, mixed> $field */
    public function typeHint(array $field): string
    {
        return match (true) {
            $field['type'] === 'bool' => 'true|false',
            $field['range'] !== null => 'integer ' . $field['range'][0] . '-' . $field['range'][1],
            $field['options'] !== [] => implode('|', array_column($field['options'], 'id')),
            default => 'text',
        };
    }

    public static function display(mixed $value, bool $sensitive = false): string
    {
        return match (true) {
            $sensitive => '(hidden)',
            $value === null => '(not set)',
            is_bool($value) => $value ? 'true' : 'false',
            is_string($value) && $value === '' => '(empty)',
            is_string($value) => str_replace("\n", ', ', $value),
            default => (string) json_encode($value),
        };
    }

    /** Asks for confirmation unless --yes was given; non-interactive runs without --yes are refused. */
    public function confirm(SymfonyStyle $io, InputInterface $input, string $question): bool
    {
        if ($input->hasOption('yes') && $input->getOption('yes')) {
            return true;
        }
        if (!$input->isInteractive()) {
            $io->error('Confirmation required. Re-run with --yes to confirm in non-interactive environments.');

            return false;
        }

        return $io->confirm($question, false);
    }

    public function printState(SymfonyStyle $io, ConfigLockState $state): void
    {
        $label = ['locked' => 'ENABLED (locked)', 'unlocked' => 'DISABLED (unlocked)', 'temporary' => 'TEMPORARILY UNLOCKED'][$state->mode];
        $io->definitionList(
            ['Security Configuration Lock' => $label],
            ['Configuration management mode' => ['locked' => 'Locked Mode', 'unlocked' => 'Unlocked Mode', 'temporary' => 'Temporary Unlocked Mode'][$state->mode]],
            ['Administration configuration editing' => $state->writable() ? 'ALLOWED (administrators)' : 'BLOCKED'],
            ['Admin API configuration writes' => $state->writable() ? 'ALLOWED (administrators)' : 'BLOCKED'],
            ['Trusted CLI configuration management' => 'ALLOWED'],
            ['Lock source' => $state->source],
            ['Last change' => $state->changedAt ? $state->changedAt . ' UTC by ' . $state->changedBy : '—'],
            ['Temporary unlock expires' => $state->mode === 'temporary' ? $state->expiresAt . ' UTC' : ($state->source === 'expired' ? 'expired at ' . $state->expiresAt . ' UTC' : '—')],
            ['Remaining' => $state->remainingSeconds() !== null ? gmdate('H:i:s', (int) $state->remainingSeconds()) : '—'],
            ['Environment override' => ConfigLockService::environmentValue() ? ConfigLockService::ENV . '=locked' : 'none'],
            ['Recommended action' => $state->recommendation()],
        );
    }
}
