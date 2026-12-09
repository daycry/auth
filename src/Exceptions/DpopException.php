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
 * A DPoP proof (RFC 9449) was missing, invalid, replayed or lacked the server
 * nonce. The message is for logs only; clients receive the error code.
 */
class DpopException extends RuntimeException
{
    public const INVALID_PROOF = 'invalid_dpop_proof';
    public const USE_NONCE     = 'use_dpop_nonce';

    /**
     * @param string      $error RFC 9449 error code.
     * @param string|null $nonce Fresh server nonce to return in `DPoP-Nonce`.
     */
    public function __construct(string $message, public readonly string $error = self::INVALID_PROOF, public readonly ?string $nonce = null)
    {
        parent::__construct($message);
    }

    /**
     * The proof is missing or does not validate.
     */
    public static function invalid(string $detail): self
    {
        return new self('Invalid DPoP proof: ' . $detail);
    }

    /**
     * The proof must carry the given server nonce.
     */
    public static function useNonce(string $nonce): self
    {
        return new self('DPoP proof must carry the server nonce.', self::USE_NONCE, $nonce);
    }
}
