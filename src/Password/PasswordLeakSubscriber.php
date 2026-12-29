<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Shopware\Core\Checkout\Customer\Event\CustomerLoginEvent;
use Shopware\Core\Framework\DataAbstractionLayer\Event\EntityWrittenEvent;
use Shopware\Core\Framework\Validation\BuildValidationEvent;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

/**
 * Leaked-password checks outside the admin login:
 * - customer logins: a leaked password is recorded and listed in the scan report (the login continues);
 * - customer registration, password change and reset refuse leaked passwords;
 * - Administration passwords set in the user editor or own profile are refused when leaked (unless the password
 *   policy's own breach check is active, which already covers those routes);
 * - whenever a password changes, an old leak record no longer applies.
 */
final class PasswordLeakSubscriber implements EventSubscriberInterface
{
    /** Admin API routes that can set an admin password. */
    private const ADMIN_PASSWORD_ROUTES = ['api.change.me', 'api.user.update', 'api.user.create'];

    public function __construct(
        private readonly PwnedPasswords $pwnedPasswords,
        private readonly PasswordCheckStore $store,
        private readonly LeakedPasswordSettings $config,
        private readonly RequestStack $requestStack,
        private readonly Entitlements $entitlements,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            CustomerLoginEvent::class => 'onCustomerLogin',
            'framework.validation.customer.create' => 'addPasswordConstraint',
            'framework.validation.customer.profile.create' => 'addPasswordConstraint',
            'framework.validation.customer.password.update' => 'addPasswordConstraint',
            // After routing (32) and the JSON body transformer, before the controller.
            KernelEvents::REQUEST => ['onAdminRequest', 8],
            'customer.written' => 'onCustomerWritten',
            'user.written' => 'onUserWritten',
        ];
    }

    public function onCustomerLogin(CustomerLoginEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::LEAKED_PASSWORDS)) {
            return;
        }
        $request = $this->requestStack->getMainRequest();
        // Only real password logins (not "log in as customer", guest checkout or the login right after
        // registering, whose password was just checked).
        if (!$this->config->enabled() || $request === null
            || str_contains((string) $request->attributes->get('_route', ''), 'register')) {
            return;
        }

        $password = $request->request->get('password');
        if (!\is_string($password) || $password === '') {
            return;
        }

        $count = $this->pwnedPasswords->breachCount($password);
        $customerId = $event->getCustomer()->getId();
        if ($count > 0) {
            $this->store->markBreached(PasswordCheckStore::CUSTOMER, $customerId, $count);
        } elseif ($count === 0) {
            $this->store->forget(PasswordCheckStore::CUSTOMER, $customerId);
        }
    }

    public function addPasswordConstraint(BuildValidationEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::LEAKED_PASSWORDS)) {
            return;
        }
        if (!$this->config->enabled()) {
            return;
        }

        // Change/reset forms set "newPassword" (their "password" is the current one); registration sets
        // "password"; guest registrations have neither.
        $definition = $event->getDefinition();
        foreach (['newPassword', 'password'] as $field) {
            if ($definition->getProperty($field) !== []) {
                $definition->add($field, new NotPwnedPassword());

                return;
            }
        }
    }

    public function onAdminRequest(RequestEvent $event): void
    {
        if (!$this->entitlements->allows(Feature::LEAKED_PASSWORDS)) {
            return;
        }
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$this->config->enabled()
            || !\in_array($request->attributes->get('_route'), self::ADMIN_PASSWORD_ROUTES, true)) {
            return;
        }

        $password = $request->request->get('password');
        if (!\is_string($password) || $password === '') {
            return;
        }

        $count = $this->pwnedPasswords->breachCount($password);
        if ($count > 0) {
            throw new BadRequestHttpException(\sprintf('This password appears %s times in known data breaches. Choose a different password.', number_format($count)));
        }
    }

    public function onCustomerWritten(EntityWrittenEvent $event): void
    {
        $this->store->clearBreached(PasswordCheckStore::CUSTOMER, $this->idsWithNewPassword($event));
    }

    public function onUserWritten(EntityWrittenEvent $event): void
    {
        $this->store->clearBreached(PasswordCheckStore::ADMIN, $this->idsWithNewPassword($event));
    }

    /**
     * @return list<string>
     */
    private function idsWithNewPassword(EntityWrittenEvent $event): array
    {
        $ids = [];
        foreach ($event->getWriteResults() as $result) {
            if (\array_key_exists('password', $result->getPayload()) && \is_string($result->getPrimaryKey())) {
                $ids[] = $result->getPrimaryKey();
            }
        }

        return $ids;
    }
}
