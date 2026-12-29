<?php declare(strict_types=1);

namespace Solu1Guard25\Password;

use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\ConstraintValidator;
use Symfony\Component\Validator\Exception\UnexpectedTypeException;
use Solu1Guard25\License\Entitlements;
use Solu1Guard25\License\Feature;

final class NotPwnedPasswordValidator extends ConstraintValidator
{
    public function __construct(
        private readonly PwnedPasswords $pwnedPasswords,
        private readonly Entitlements $entitlements,
    ) {
    }

    public function validate(#[\SensitiveParameter] mixed $value, Constraint $constraint): void
    {
        if (!$this->entitlements->allows(Feature::LEAKED_PASSWORDS)) {
            return;
        }
        if (!$constraint instanceof NotPwnedPassword) {
            throw new UnexpectedTypeException($constraint, NotPwnedPassword::class);
        }
        if (!\is_string($value) || $value === '') {
            return; // NotBlank/Length report these
        }

        $count = $this->pwnedPasswords->breachCount($value);
        if ($count === null || $count === 0) {
            return; // unreachable service: do not block registrations; logins check again
        }

        $this->context->buildViolation($constraint->message)
            ->setParameter('%count%', number_format($count))
            ->setCode(NotPwnedPassword::CODE)
            ->addViolation();
    }
}
