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

namespace Daycry\Auth\Entities;

/**
 * An HMAC-SHA256 request-signing key (identity type `hmac_sha256`).
 *
 * Columns: `secret` = the public key id (`hk_…`, unique), `secret2` = the
 * shared secret encrypted with `service('encrypter')`, `extra` = serialized
 * scopes (same semantics as access tokens, so can()/cant() are inherited).
 *
 * Right after generation the entity also carries `raw_secret`, the plain
 * shared secret, which is never stored and never shown again.
 */
class HmacToken extends AccessToken
{
    /**
     * The public key id sent in the `Authorization` header.
     */
    public function keyId(): string
    {
        return (string) $this->secret;
    }
}
