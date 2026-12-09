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

use Daycry\Auth\Entities\OidcConsent;

/**
 * Consents users granted to OpenID Connect clients
 * (`Config\Auth::$tables['oidc_consents']`).
 */
class OidcConsentModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = OidcConsent::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = ['user_id', 'oidc_client_id', 'scopes', 'granted_at', 'revoked_at'];
    protected $useTimestamps  = false;

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['oidc_consents'] ?? 'auth_oidc_consents';
    }
}
