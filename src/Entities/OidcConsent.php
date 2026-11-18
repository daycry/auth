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
 * Scopes a user agreed to release to a client.
 *
 * @property string|null $client_id      Public client id (joined in listings only).
 * @property string|null $client_name    Client display name (joined in listings only).
 * @property Time        $granted_at
 * @property int|string  $id
 * @property int         $oidc_client_id
 * @property int         $user_id
 */
class OidcConsent extends Entity
{
    protected $casts = [
        'id'             => 'integer',
        'oidc_client_id' => 'integer',
        'user_id'        => 'integer',
    ];
    protected $dates = ['granted_at', 'revoked_at'];

    /**
     * @return list<string>
     */
    public function scopeList(): array
    {
        return OidcRefreshToken::splitList((string) ($this->attributes['scopes'] ?? ''));
    }

    /**
     * Whether every requested scope is already covered by this consent.
     *
     * @param list<string> $scopes
     */
    public function covers(array $scopes): bool
    {
        return array_diff($scopes, $this->scopeList()) === [];
    }
}
