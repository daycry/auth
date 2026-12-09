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

use Daycry\Auth\Entities\OidcClient;

/**
 * Registered OpenID Connect clients (`Config\Auth::$tables['oidc_clients']`).
 */
class OidcClientModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = OidcClient::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'client_id', 'secret_hash', 'name', 'redirect_uris', 'post_logout_redirect_uris',
        'allowed_scopes', 'first_party', 'token_endpoint_auth_method', 'revoked_at',
    ];
    protected $useTimestamps = true;
    protected $createdField  = 'created_at';
    protected $updatedField  = 'updated_at';

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['oidc_clients'] ?? 'auth_oidc_clients';
    }
}
