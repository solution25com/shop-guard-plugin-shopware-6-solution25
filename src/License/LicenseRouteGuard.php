<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final class LicenseRouteGuard implements EventSubscriberInterface
{
    public const ANY = 'any';
    private const PREFIX = 'api.action.s25_guard25.';
    private const ALWAYS = ['license', 'license_activate', 'license_deactivate', 'license_refresh', 'license_consent', 'license_plans', 'config_lock'];
    private const ROUTES = [
        'locks' => Feature::IP_BLOCKING,
        'lock_remove' => Feature::IP_BLOCKING,
        'firewall' => Feature::IP_BLOCKING,
        'firewall_ban' => Feature::IP_BLOCKING,
        'firewall_unban' => Feature::IP_BLOCKING,
        'audit' => Feature::ACTIVITY_LOG,
        'cloud_activity' => Feature::OFFSITE_LOG,
        '2fa.status' => Feature::TWO_FACTOR,
        '2fa.enroll' => Feature::TWO_FACTOR,
        '2fa.confirm' => Feature::TWO_FACTOR,
        '2fa.verify' => Feature::TWO_FACTOR,
        '2fa.transfer' => Feature::TWO_FACTOR,
        '2fa.recovery_codes' => Feature::TWO_FACTOR,
        '2fa.disable' => Feature::TWO_FACTOR,
        '2fa.reset' => Feature::TWO_FACTOR,
        'user_status' => Feature::TWO_FACTOR,
        'sessions' => Feature::TWO_FACTOR,
        'sessions.end' => Feature::TWO_FACTOR,
        'sessions.end_others' => Feature::TWO_FACTOR,
        'sessions.user' => Feature::TWO_FACTOR,
        'sessions.user_end' => Feature::TWO_FACTOR,
        'admin_allowlist' => Feature::IP_BLOCKING,
        'password.leaked' => Feature::LEAKED_PASSWORDS,
        'password.replace_leaked' => Feature::LEAKED_PASSWORDS,
        'scan.status' => Feature::MALWARE_SCAN,
        'scan.issues' => Feature::MALWARE_SCAN,
        'scan.start' => Feature::MALWARE_SCAN,
        'scan.issue_action' => Feature::MALWARE_SCAN,
        'scan.accept_file_changes' => Feature::MALWARE_SCAN,
        'scan.cloud_log' => Feature::CLOUD_CHECK,
        'notifications' => Feature::EMAIL_ALERTS,
        'notifications_test' => Feature::EMAIL_ALERTS,
        'notifications_retry' => Feature::EMAIL_ALERTS,
        'alert_channels' => Feature::ALERT_CHANNELS,
        'alert_channels_test' => Feature::ALERT_CHANNELS,
        'scripts' => Feature::SCRIPT_MONITORING,
        'scripts_approve' => Feature::SCRIPT_MONITORING,
        'license_services' => self::ANY,
        'configuration' => self::ANY,
        'configuration_save' => self::ANY,
    ];

    public function __construct(private readonly Entitlements $entitlements)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::CONTROLLER => ['guard', -2]];
    }

    public static function featureOf(string $route): ?string
    {
        if (!str_starts_with($route, self::PREFIX)) {
            return null;
        }
        $name = substr($route, \strlen(self::PREFIX));
        if (\in_array($name, self::ALWAYS, true)) {
            return null;
        }

        return self::ROUTES[$name] ?? self::ANY;
    }

    public function guard(ControllerEvent $event): void
    {
        $route = $event->getRequest()->attributes->get('_route');
        $feature = \is_string($route) ? self::featureOf($route) : null;
        if ($feature === null) {
            return;
        }
        if (!$this->entitlements->active()) {
            $this->deny($event, 'license_inactive');

            return;
        }
        if ($feature !== self::ANY && !$this->entitlements->allows($feature)) {
            $this->deny($event, 'feature_not_in_plan');
        }
    }

    private function deny(ControllerEvent $event, string $reason): void
    {
        $event->setController(static fn () => new JsonResponse(['error' => $reason], 403, ['Cache-Control' => 'no-store']));
    }
}
