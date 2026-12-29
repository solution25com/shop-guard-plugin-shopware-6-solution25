<?php declare(strict_types=1);

namespace Solu1Guard25\ConfigLock;

final class ConfigLockState
{
    public const LOCKED = 'locked';
    public const UNLOCKED = 'unlocked';
    public const TEMPORARY = 'temporary';

    public function __construct(
        public readonly string $mode,
        public readonly string $source,
        public readonly ?string $expiresAt = null,
        public readonly ?string $changedAt = null,
        public readonly ?string $changedBy = null,
    ) {
    }

    public function writable(): bool
    {
        return $this->mode !== self::LOCKED;
    }

    public function remainingSeconds(): ?int
    {
        return $this->mode === self::TEMPORARY && $this->expiresAt !== null
            ? max(0, strtotime($this->expiresAt . ' UTC') - time()) : null;
    }

    public function recommendation(): string
    {
        return match (true) {
            $this->source === 'invalid' => 'The stored lock state failed its integrity check (edited outside the CLI). Investigate, then run `bin/console solution25:guard25:config:lock`.',
            $this->source === 'unavailable' => 'The lock state could not be read. Run `bin/console database:migrate Solu1Guard25 --all` and `bin/console solution25:guard25:config:lock`.',
            $this->mode === self::UNLOCKED => 'The Configuration Lock is off. Recommended: switch it on with `bin/console solution25:guard25:config:lock`.',
            $this->mode === self::TEMPORARY => 'Configuration is temporarily editable and locks automatically at expiry. Lock earlier with `bin/console solution25:guard25:config:lock`.',
            default => 'No action needed. For changes use `bin/console solution25:guard25:config:set` or a temporary unlock.',
        };
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'mode' => $this->mode, 'source' => $this->source, 'writable' => $this->writable(),
            'administrationEditing' => $this->writable(), 'adminApiWrites' => $this->writable(), 'cliManagement' => true,
            'expiresAt' => $this->expiresAt, 'remainingSeconds' => $this->remainingSeconds(),
            'changedAt' => $this->changedAt, 'changedBy' => $this->changedBy, 'recommendation' => $this->recommendation(),
            'commands' => [
                'status' => 'bin/console solution25:guard25:config:lock-status',
                'lock' => 'bin/console solution25:guard25:config:lock',
                'temporaryUnlock' => 'bin/console solution25:guard25:config:unlock --duration=30m',
                'set' => 'bin/console solution25:guard25:config:set <key> <value>',
            ],
        ];
    }
}
