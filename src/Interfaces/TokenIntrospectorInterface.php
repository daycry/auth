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

namespace Daycry\Auth\Interfaces;

/**
 * RFC 7662 token introspection, bound as `service('tokenIntrospector')`.
 */
interface TokenIntrospectorInterface
{
    /**
     * Describes a token issued by this library.
     *
     * Implementations must return exactly `['active' => false]` for any token
     * that is unknown, malformed, expired, revoked, superseded or owned by a
     * banned/deleted user, without revealing which condition applied.
     *
     * @param string|null $tokenTypeHint `access_token` or `refresh_token` (other values are ignored).
     *
     * @return array<string, mixed>
     */
    public function introspect(string $token, ?string $tokenTypeHint = null): array;
}
