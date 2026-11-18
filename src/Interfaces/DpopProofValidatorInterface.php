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

use Daycry\Auth\Exceptions\DpopException;

/**
 * Validates DPoP proofs (RFC 9449), bound as `service('dpopProofValidator')`.
 */
interface DpopProofValidatorInterface
{
    /**
     * Validates a proof JWT for a request and returns the RFC 7638 thumbprint
     * (`jkt`) of its public key.
     *
     * @param string      $proof       The single `DPoP` header value.
     * @param string      $method      HTTP method of the request.
     * @param string      $url         Request URL; query and fragment are ignored.
     * @param string|null $accessToken When given, the proof `ath` must match it.
     *
     * @throws DpopException
     */
    public function validate(string $proof, string $method, string $url, ?string $accessToken = null): string;

    /**
     * A currently valid server nonce for the `DPoP-Nonce` header.
     */
    public function nonce(): string;
}
