<?php declare(strict_types=1);

use Shopware\Core\Content\Mail\Service\AbstractMailSender;
use Symfony\Component\Mime\Email;

/** Test double: fails a configurable number of times, then records mails. */
final class StubMailSender extends AbstractMailSender
{
    public int $failuresLeft = 0;
    /** @var list<Email> */
    public array $sent = [];

    public function getDecorated(): AbstractMailSender
    {
        throw new LogicException('not decorated');
    }

    public function send(Email $email): void
    {
        if ($this->failuresLeft > 0) {
            --$this->failuresLeft;
            throw new RuntimeException('SMTP temporarily unavailable');
        }
        $this->sent[] = $email;
    }
}
