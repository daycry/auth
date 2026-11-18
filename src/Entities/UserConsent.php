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

namespace Daycry\Auth\Entities;

use CodeIgniter\Entity\Entity;
use CodeIgniter\I18n\Time;

/**
 * One acceptance of a consent document (auth_user_consents row).
 *
 * @property Time|null   $accepted_at
 * @property string      $document
 * @property int|null    $id
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property int         $user_id
 * @property string      $version
 * @property Time|null   $withdrawn_at
 */
class UserConsent extends Entity
{
    protected $casts = [
        'id'      => '?integer',
        'user_id' => 'integer',
    ];
    protected $dates = ['accepted_at', 'withdrawn_at'];

    /**
     * Whether this acceptance is still in force (not withdrawn).
     */
    public function isActive(): bool
    {
        return ($this->attributes['withdrawn_at'] ?? null) === null;
    }
}
