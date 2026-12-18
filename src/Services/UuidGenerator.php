<?php

declare(strict_types=1);

/**
 * This file is part of Daycry Auth.
 *
 * (c) Daycry <daycry9@proton.me>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Daycry\Auth\Services;

use Config\Services;
use Michalsn\CodeIgniterUuid\Config\Uuid as UuidConfig;
use Michalsn\CodeIgniterUuid\Uuid;

/**
 * Generates the UUID v7 identifiers stored in `uuid` columns.
 *
 * Prefers `service('uuid')` from michalsn/codeigniter4-uuid, so an application
 * override still applies. When an application restricts module discovery
 * (`Config\Modules::$composerPackages['only']`) without that package, the
 * service does not exist and `service('uuid')` returns null; the library then
 * builds the generator itself instead of failing.
 */
class UuidGenerator
{
    /**
     * A new UUID v7 in RFC 4122 form.
     */
    public static function uuid7(): string
    {
        $generator = static::resolveService() ?? new Uuid(config(UuidConfig::class));

        return $generator->uuid7()->toRfc4122();
    }

    /**
     * The shared `uuid` service, or null when module discovery left it out.
     */
    protected static function resolveService(): ?Uuid
    {
        if (Services::serviceExists('uuid') === null) {
            return null;
        }

        return service('uuid');
    }
}
