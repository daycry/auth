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

/**
 * Consumed SAML assertion / OIDC ID-token identifiers (`auth_sso_replay`).
 */
class SsoReplayModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = 'array';
    protected $useSoftDeletes = false;
    protected $allowedFields  = ['connection_id', 'hash', 'expires_at'];
    protected $useTimestamps  = false;

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['sso_replay'];
    }
}
