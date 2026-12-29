<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Symfony\Component\Console\ConsoleEvents;
use Symfony\Component\Console\Event\ConsoleCommandEvent;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

final class LicenseCommandGuard implements EventSubscriberInterface
{
    private const COMMANDS = [
        's25:guard25:unlock-ip' => Feature::IP_BLOCKING,
        's25:guard25:ban' => Feature::IP_BLOCKING,
        's25:guard25:reset-2fa' => Feature::TWO_FACTOR,
        's25:guard25:scan' => Feature::MALWARE_SCAN,
        's25:guard25:scan:accept-files' => Feature::MALWARE_SCAN,
        'solution25:guard25:password-audit' => Feature::SECURITY_SCAN,
        'solution25:guard25:audit' => Feature::ACTIVITY_LOG,
    ];

    public function __construct(private readonly Entitlements $entitlements)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [ConsoleEvents::COMMAND => 'guard'];
    }

    public function guard(ConsoleCommandEvent $event): void
    {
        $feature = self::COMMANDS[$event->getCommand()?->getName() ?? ''] ?? null;
        if ($feature === null) {
            return;
        }
        if (!$this->entitlements->active()) {
            $event->getOutput()->writeln('<error>guard25 is not active on this shop. Install a license first: bin/console solution25:guard25:license activate <key></error>');
            $event->disableCommand();
        } elseif (!$this->entitlements->allows($feature)) {
            $event->getOutput()->writeln('<error>This command is not part of your guard25 plan.</error>');
            $event->disableCommand();
        }
    }
}
