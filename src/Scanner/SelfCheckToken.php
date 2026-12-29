<?php declare(strict_types=1);

namespace Solu1Guard25\Scanner;

use Symfony\Component\HttpFoundation\Request;

final class SelfCheckToken
{
    public const HEADER = 'X-S25-Guard25-Self-Check';

    public function __construct(#[\SensitiveParameter] private readonly string $secret)
    {
    }

    public function create(string $path): string
    {
        return $this->forDay(new \DateTimeImmutable('now', new \DateTimeZone('UTC')), $path);
    }

    public function isValid(Request $request): bool
    {
        $token = (string) $request->headers->get(self::HEADER, '');
        if ($token === '') {
            return false;
        }
        $path = $request->getPathInfo();
        $today = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));

        return hash_equals($this->forDay($today, $path), $token) || hash_equals($this->forDay($today->modify('-1 day'), $path), $token);
    }

    private function forDay(\DateTimeImmutable $day, string $path): string
    {
        return hash_hmac('sha256', 's25-guard25-self-check|' . $day->format('Y-m-d') . '|' . $path, $this->secret);
    }
}
