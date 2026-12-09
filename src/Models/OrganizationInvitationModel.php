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

use Daycry\Auth\Entities\OrganizationInvitation;
use Daycry\Auth\Traits\GeneratesUuid;

/**
 * Pending organization invitations. `token` holds the SHA-256 hash.
 */
class OrganizationInvitationModel extends BaseModel
{
    use GeneratesUuid;

    protected $primaryKey     = 'id';
    protected $returnType     = OrganizationInvitation::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'uuid', 'organization_id', 'email', 'role', 'token', 'invited_by', 'expires_at', 'accepted_at', 'accepted_by', 'revoked_at',
    ];
    protected $useTimestamps = true;
    protected $createdField  = 'created_at';
    protected $updatedField  = 'updated_at';
    protected $beforeInsert  = ['generateUuid'];

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['organization_invitations'];
    }
}
