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

use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Traits\GeneratesUuid;

/**
 * Enterprise SSO connections (`auth_sso_connections`).
 */
class SsoConnectionModel extends BaseModel
{
    use GeneratesUuid;

    protected $primaryKey     = 'id';
    protected $returnType     = SsoConnection::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'uuid', 'organization_id', 'protocol', 'name', 'domains', 'config', 'enabled', 'jit_provisioning', 'default_role', 'enforce',
    ];
    protected $useTimestamps = true;
    protected $createdField  = 'created_at';
    protected $updatedField  = 'updated_at';
    protected $beforeInsert  = ['generateUuid'];

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['sso_connections'];
    }
}
