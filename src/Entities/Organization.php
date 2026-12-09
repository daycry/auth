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
 * A tenant: users join it through memberships with an organization role.
 *
 * @property int         $id
 * @property string      $name
 * @property array|null  $settings
 * @property string      $slug
 * @property string|null $uuid
 */
class Organization extends Entity
{
    protected $casts = [
        'id'       => 'integer',
        'settings' => '?json-array',
    ];
    protected $dates = ['created_at', 'updated_at', 'deleted_at'];

    /**
     * Public representation (no internal ids).
     *
     * @return array<string, mixed>
     */
    public function toPublicArray(): array
    {
        return [
            'id'         => $this->uuid,
            'name'       => $this->name,
            'slug'       => $this->slug,
            'settings'   => $this->settings ?? [],
            'created_at' => (string) ($this->created_at ?? ''),
        ];
    }
}
