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

use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Traits\GeneratesUuid;

/**
 * SCIM bearer tokens (`auth_scim_tokens`). `token` holds the SHA-256 hash.
 */
class ScimTokenModel extends BaseModel
{
    use GeneratesUuid;

    protected $primaryKey     = 'id';
    protected $returnType     = ScimToken::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = ['uuid', 'organization_id', 'name', 'token', 'last_used_at', 'expires_at', 'revoked_at'];
    protected $useTimestamps  = true;
    protected $createdField   = 'created_at';
    protected $updatedField   = 'updated_at';
    protected $beforeInsert   = ['generateUuid'];

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['scim_tokens'];
    }
}
