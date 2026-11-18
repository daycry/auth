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

use Daycry\Auth\Entities\OidcAuthorizationCode;

/**
 * Single-use OpenID Connect authorization codes
 * (`Config\Auth::$tables['oidc_authorization_codes']`).
 */
class OidcAuthorizationCodeModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = OidcAuthorizationCode::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'code_hash', 'oidc_client_id', 'user_id', 'redirect_uri', 'scopes', 'nonce', 'code_challenge',
        'auth_time', 'amr', 'refresh_family', 'access_token_jti', 'expires_at', 'used_at',
    ];
    protected $useTimestamps = true;
    protected $createdField  = 'created_at';
    protected $updatedField  = '';

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['oidc_authorization_codes'] ?? 'auth_oidc_authorization_codes';
    }
}
