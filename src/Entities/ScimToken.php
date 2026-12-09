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

use CodeIgniter\I18n\Time;

/**
 * A SCIM bearer token scoped to one organization (only its SHA-256 hash is stored).
 *
 * @property Time|null   $expires_at
 * @property int         $id
 * @property Time|null   $last_used_at
 * @property string|null $name
 * @property int         $organization_id
 * @property Time|null   $revoked_at
 * @property string|null $uuid
 */
class ScimToken extends Entity
{
    protected $casts = [
        'id'              => 'integer',
        'organization_id' => 'integer',
    ];
    protected $dates = ['last_used_at', 'expires_at', 'revoked_at', 'created_at', 'updated_at'];

    /**
     * Not revoked and not expired.
     */
    public function isUsable(): bool
    {
        return $this->revoked_at === null
            && ($this->expires_at === null || $this->expires_at->getTimestamp() > time());
    }
}
