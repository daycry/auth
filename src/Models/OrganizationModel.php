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

use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Traits\GeneratesUuid;

/**
 * Organizations (tenants). Soft-deleted rows keep their slug reserved.
 */
class OrganizationModel extends BaseModel
{
    use GeneratesUuid;

    protected $primaryKey     = 'id';
    protected $returnType     = Organization::class;
    protected $useSoftDeletes = true;
    protected $allowedFields  = ['uuid', 'name', 'slug', 'settings'];
    protected $useTimestamps  = true;
    protected $createdField   = 'created_at';
    protected $updatedField   = 'updated_at';
    protected $deletedField   = 'deleted_at';
    protected $beforeInsert   = ['generateUuid'];

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['organizations'];
    }
}
