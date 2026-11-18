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

use Daycry\Auth\Entities\UserConsent;

/**
 * Raw access to the consent history table. Application code should use the
 * `consentRepository` service.
 */
class UserConsentModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = UserConsent::class;
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'user_id', 'document', 'version', 'accepted_at', 'withdrawn_at', 'ip_address', 'user_agent',
    ];
    protected $useTimestamps = false;

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['user_consents'] ?? 'auth_user_consents';
    }

    /**
     * Whether the consent table has been migrated.
     */
    public function tableExists(): bool
    {
        return $this->db->tableExists($this->table);
    }
}
