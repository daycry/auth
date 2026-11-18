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

use CodeIgniter\I18n\Time;

/**
 * A single-use authorization code (stored as a SHA-256 hash).
 *
 * @property string|null $access_token_jti
 * @property int|null    $auth_time
 * @property string|null $code_challenge
 * @property Time        $expires_at
 * @property int|string  $id
 * @property string|null $nonce
 * @property int         $oidc_client_id
 * @property string      $redirect_uri
 * @property string|null $refresh_family
 * @property Time|null   $used_at
 * @property int         $user_id
 */
class OidcAuthorizationCode extends Entity
{
    protected $casts = [
        'id'             => 'integer',
        'oidc_client_id' => 'integer',
        'user_id'        => 'integer',
        'auth_time'      => '?integer',
    ];
    protected $dates = ['expires_at', 'used_at', 'created_at'];

    /**
     * @return list<string>
     */
    public function scopeList(): array
    {
        return OidcRefreshToken::splitList((string) ($this->attributes['scopes'] ?? ''));
    }

    /**
     * @return list<string>
     */
    public function amrList(): array
    {
        return OidcRefreshToken::decodeAmr($this->attributes['amr'] ?? null);
    }

    /**
     * Whether the code was already exchanged.
     */
    public function isUsed(): bool
    {
        $used = $this->attributes['used_at'] ?? null;

        return $used !== null && $used !== '';
    }

    /**
     * Whether the code is past its expiry.
     */
    public function isExpired(): bool
    {
        return $this->expires_at->getTimestamp() <= time();
    }
}
