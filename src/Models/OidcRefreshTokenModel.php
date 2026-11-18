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

namespace Daycry\Auth\Models;

use Daycry\Auth\Entities\OidcRefreshToken;

/**
 * Rotating OpenID Connect refresh tokens
 * (`Config\Auth::$tables['oidc_refresh_tokens']`).
 */
class OidcRefreshTokenModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = OidcRefreshToken::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'token_hash', 'family', 'oidc_client_id', 'user_id', 'scopes', 'auth_time', 'amr',
        'expires_at', 'family_expires_at', 'revoked_at', 'replaced_by',
    ];
    protected $useTimestamps = true;
    protected $createdField  = 'created_at';
    protected $updatedField  = '';

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['oidc_refresh_tokens'] ?? 'auth_oidc_refresh_tokens';
    }
}
