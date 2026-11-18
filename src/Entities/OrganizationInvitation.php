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
 * A pending invitation to join an organization. Only the SHA-256 hash of the
 * token is stored (`token` column).
 *
 * @property Time|null   $accepted_at
 * @property string      $email
 * @property Time        $expires_at
 * @property int         $id
 * @property int|null    $invited_by
 * @property int         $organization_id
 * @property Time|null   $revoked_at
 * @property string      $role
 * @property string|null $uuid
 */
class OrganizationInvitation extends Entity
{
    protected $casts = [
        'id'              => 'integer',
        'organization_id' => 'integer',
        'invited_by'      => '?integer',
        'accepted_by'     => '?integer',
    ];
    protected $dates = ['expires_at', 'accepted_at', 'revoked_at', 'created_at', 'updated_at'];

    /**
     * Neither accepted, revoked nor expired.
     */
    public function isPending(): bool
    {
        return $this->accepted_at === null
            && $this->revoked_at === null
            && $this->expires_at instanceof Time
            && $this->expires_at->getTimestamp() > time();
    }

    /**
     * Public representation: never includes the token hash.
     *
     * @return array<string, mixed>
     */
    public function toPublicArray(): array
    {
        return [
            'id'         => $this->uuid,
            'email'      => $this->email,
            'role'       => $this->role,
            'expires_at' => (string) ($this->expires_at ?? ''),
            'created_at' => (string) ($this->created_at ?? ''),
        ];
    }
}
