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

namespace Daycry\Auth\Exceptions;

use RuntimeException;

/**
 * A JSON Web Key, JSON Web Signature or key set could not be parsed or verified.
 *
 * Messages are safe to log but are deliberately not shown to end users: callers
 * translate any failure into a generic "invalid token" response.
 */
class JoseException extends RuntimeException
{
    public const MALFORMED           = 1;
    public const UNSUPPORTED         = 2;
    public const UNKNOWN_KEY         = 3;
    public const INVALID_SIGNATURE   = 4;
    public const INVALID_CLAIMS      = 5;
    public const KEY_SET_UNAVAILABLE = 6;

    public static function malformed(string $detail): self
    {
        return new self('Malformed JOSE object: ' . $detail, self::MALFORMED);
    }

    public static function unsupported(string $detail): self
    {
        return new self('Unsupported JOSE feature: ' . $detail, self::UNSUPPORTED);
    }

    public static function unknownKey(): self
    {
        return new self('No key in the key set matches the signature header.', self::UNKNOWN_KEY);
    }

    public static function invalidSignature(): self
    {
        return new self('The signature does not verify.', self::INVALID_SIGNATURE);
    }

    public static function invalidClaims(string $detail): self
    {
        return new self('Invalid claims: ' . $detail, self::INVALID_CLAIMS);
    }

    public static function keySetUnavailable(string $detail): self
    {
        return new self('Key set unavailable: ' . $detail, self::KEY_SET_UNAVAILABLE);
    }
}
