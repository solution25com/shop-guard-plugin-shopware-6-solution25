<?php declare(strict_types=1);

namespace Solu1Guard25\Firewall;

use Shopware\Core\Checkout\Customer\Exception\BadCredentialsException;
use Shopware\Core\Checkout\Customer\Exception\CustomerNotFoundException;
use Shopware\Core\Checkout\Customer\SalesChannel\AbstractLoginRoute;
use Shopware\Core\Framework\Validation\DataBag\RequestDataBag;
use Shopware\Core\System\SalesChannel\ContextTokenResponse;
use Shopware\Core\System\SalesChannel\SalesChannelContext;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class StorefrontLoginRouteDecorator extends AbstractLoginRoute
{
    public function __construct(
        private readonly AbstractLoginRoute $decorated,
        private readonly StorefrontLoginGuard $guard,
        private readonly Entitlements $entitlements,
    ) {
    }

    public function getDecorated(): AbstractLoginRoute
    {
        return $this->decorated;
    }

    public function login(#[\SensitiveParameter] RequestDataBag $data, SalesChannelContext $context): ContextTokenResponse
    {
        try {
            return $this->decorated->login($data, $context);
        } catch (BadCredentialsException|CustomerNotFoundException $exception) {
            if ($this->entitlements->allows(Feature::IP_BLOCKING)) {
                $this->guard->registerFailure((string) $data->get('email', $data->get('username', '')));
            }

            throw $exception;
        }
    }
}
