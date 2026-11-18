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
 * A rotating refresh token (stored as a SHA-256 hash) in a grant family.
 *
 * @property int|null   $auth_time
 * @property Time       $expires_at
 * @property string     $family
 * @property Time       $family_expires_at
 * @property int|string $id
 * @property int        $oidc_client_id
 * @property int|null   $replaced_by
 * @property Time|null  $revoked_at
 * @property int        $user_id
 */
class OidcRefreshToken extends Entity
{
    protected $casts = [
        'id'             => 'integer',
        'oidc_client_id' => 'integer',
        'user_id'        => 'integer',
        'auth_time'      => '?integer',
        'replaced_by'    => '?integer',
    ];
    protected $dates = ['expires_at', 'family_expires_at', 'revoked_at', 'created_at'];

    /**
     * @return list<string>
     */
    public function scopeList(): array
    {
        return self::splitList((string) ($this->attributes['scopes'] ?? ''));
    }

    /**
     * @return list<string>
     */
    public function amrList(): array
    {
        return self::decodeAmr($this->attributes['amr'] ?? null);
    }

    /**
     * Whether the token was revoked (rotated, reused, revoked by the user...).
     */
    public function isRevoked(): bool
    {
        $revoked = $this->attributes['revoked_at'] ?? null;

        return $revoked !== null && $revoked !== '';
    }

    /**
     * Whether the token was consumed by a rotation (a later use is a replay).
     */
    public function wasRotated(): bool
    {
        return $this->replaced_by !== null;
    }

    /**
     * Whether the token, or its family, is past its expiry.
     */
    public function isExpired(): bool
    {
        $now = time();

        return $this->expires_at->getTimestamp() <= $now || $this->family_expires_at->getTimestamp() <= $now;
    }

    /**
     * Splits a space-delimited list, dropping empty items.
     *
     * @return list<string>
     */
    public static function splitList(string $value): array
    {
        return array_values(array_filter(explode(' ', $value), static fn (string $item): bool => $item !== ''));
    }

    /**
     * Decodes a stored JSON `amr` list.
     *
     * @return list<string>
     */
    public static function decodeAmr(mixed $json): array
    {
        if (! is_string($json) || $json === '') {
            return [];
        }

        $amr = json_decode($json, true);

        return is_array($amr) ? array_values(array_filter($amr, is_string(...))) : [];
    }
}
