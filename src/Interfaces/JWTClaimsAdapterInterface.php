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

use Daycry\Auth\Exceptions\InvalidJWTException;

/**
 * Optional extension of {@see JWTAdapterInterface} for adapters that can
 * expose the validated registered claims of an access token. Token
 * introspection (RFC 7662) uses it to report `iat` and `exp`; adapters that do
 * not implement it are still supported (those members are then omitted).
 */
interface JWTClaimsAdapterInterface extends JWTAdapterInterface
{
    /**
     * Validates the token like decode() and returns its claims, with
     * `iat`, `nbf` and `exp` as integer Unix timestamps.
     *
     * @return array<string, mixed>
     *
     * @throws InvalidJWTException When the token is invalid.
     */
    public function claims(string $encodedToken): array;
}
