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

use Daycry\Auth\Entities\UserIdentity;

/**
 * Optional capability of a {@see JwtTokenRepositoryInterface}: binding a
 * refresh-token family to a DPoP key (RFC 9449 §5). Rotation must carry the
 * binding to the replacement token. `JwtController` refuses to issue
 * DPoP-bound tokens when the configured repository lacks this capability.
 */
interface SenderConstrainedRefreshTokenInterface
{
    /**
     * Binds an issued refresh token (and therefore its family) to a JWK thumbprint.
     */
    public function bindRefreshTokenKey(int $userId, string $rawToken, string $jkt): void;

    /**
     * The JWK thumbprint a refresh token is bound to, or null.
     */
    public function refreshTokenKey(UserIdentity $identity): ?string;
}
