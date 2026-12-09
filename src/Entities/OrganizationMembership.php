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

/**
 * A user's membership of an organization.
 *
 * @property string|null $external_id     SCIM externalId (per organization)
 * @property int         $id
 * @property bool        $managed         Account provisioned by this organization (SCIM / SSO JIT)
 * @property string|null $managed_source  `scim` or `sso`
 * @property int         $organization_id
 * @property array|null  $profile         Organization-scoped profile attributes (SCIM name, displayName)
 * @property string      $role
 * @property string      $status          `active` or `suspended`
 * @property int         $user_id
 */
class OrganizationMembership extends Entity
{
    public const STATUS_ACTIVE    = 'active';
    public const STATUS_SUSPENDED = 'suspended';
    public const SOURCE_SCIM      = 'scim';
    public const SOURCE_SSO       = 'sso';

    protected $casts = [
        'id'              => 'integer',
        'organization_id' => 'integer',
        'user_id'         => 'integer',
        'managed'         => 'int_bool',
        'profile'         => '?json-array',
    ];
    protected $dates = ['created_at', 'updated_at'];

    public function isActive(): bool
    {
        return $this->status === self::STATUS_ACTIVE;
    }

    /**
     * Whether the account was provisioned by (and is managed by) this organization.
     */
    public function isManaged(): bool
    {
        return (bool) $this->managed;
    }
}
