<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Symfony\Component\Validator\Constraint;

/**
 * The password must not appear in known data breaches (Have I Been Pwned).
 */
#[\Attribute]
final class NotPwnedPassword extends Constraint
{
    public const CODE = 'SOLUTION25_GUARD25_PASSWORD_LEAKED';

    public string $message = 'This password appears %count% times in known data breaches. Choose a different password.';
}
