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

namespace Daycry\Auth\Libraries\Jose;

use Daycry\Auth\Exceptions\JoseException;

/**
 * Unpadded base64url (RFC 7515 §2) with strict decoding.
 */
final class Base64Url
{
    public static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * @throws JoseException When the input is not canonical unpadded base64url.
     */
    public static function decode(string $data): string
    {
        if ($data !== '' && preg_match('/\A[A-Za-z0-9_-]+\z/', $data) !== 1) {
            throw JoseException::malformed('invalid base64url characters');
        }
        if (strlen($data) % 4 === 1) {
            throw JoseException::malformed('invalid base64url length');
        }

        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        if ($decoded === false || self::encode($decoded) !== $data) {
            throw JoseException::malformed('non-canonical base64url');
        }

        return $decoded;
    }
}
