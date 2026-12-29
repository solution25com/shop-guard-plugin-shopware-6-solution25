<?php declare(strict_types=1);

namespace Solu1Guard25\ConfigLock;

use Shopware\Core\Framework\HttpException;
use Symfony\Component\HttpFoundation\Response;

final class ConfigurationLockedException extends HttpException
{
    public const CODE = 'SOLUTION25_GUARD25_CONFIGURATION_LOCKED';
    public const LIFECYCLE_CODE = 'SOLUTION25_GUARD25_LIFECYCLE_PROTECTED';
    public const INTEGRATION_CODE = 'SOLUTION25_GUARD25_ADMIN_INTEGRATION_RESTRICTED';

    public static function locked(): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::CODE,
            'Security configuration is locked. Configuration changes are only permitted through authorized server-side management commands (bin/console solution25:guard25:config:*).');
    }

    public static function lockedForCli(): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::CODE,
            'Security configuration is locked. Use bin/console solution25:guard25:config:set (or a temporary unlock) instead of generic configuration commands.');
    }

    public static function lifecycle(string $operation): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::LIFECYCLE_CODE,
            'The security plugin cannot be ' . $operation . ' through the Administration or Admin API. Use bin/console on the server.');
    }

    public static function adminIntegration(): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::INTEGRATION_CODE,
            'Integrations with administrator rights or roles can only be created on the server (bin/console integration:create --admin).');
    }
}
