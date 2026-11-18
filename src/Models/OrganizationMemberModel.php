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

use Daycry\Auth\Entities\OrganizationMembership;

/**
 * Organization memberships (`auth_organization_users`).
 */
class OrganizationMemberModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = OrganizationMembership::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'organization_id', 'user_id', 'role', 'status', 'managed', 'managed_source', 'external_id', 'profile',
    ];
    protected $useTimestamps = true;
    protected $createdField  = 'created_at';
    protected $updatedField  = 'updated_at';

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['organization_users'];
    }
}
