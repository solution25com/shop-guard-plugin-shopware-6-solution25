<?php declare(strict_types=1);

namespace Solu1Guard25\Authentication;

use Shopware\Core\Framework\Api\Util\AccessKeyHelper;

final class PersonalCredentialPolicy
{
    public static function isPersonalClient(string $clientId): bool
    {
        try {
            return AccessKeyHelper::getOrigin($clientId) === 'user';
        } catch (\Throwable) {
            return false;
        }
    }
}
