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

namespace Daycry\Auth\Authorization;

use Daycry\Auth\Config\AuthOrganizations;

/**
 * Organization role catalogue (`AuthOrganizations::$roles`) and permission
 * matching. Matching mirrors the global RBAC: `*`, exact names and
 * `scope.*` wildcards, case-insensitively.
 */
class OrganizationRoles
{
    /**
     * The role that owns an organization (guarded by the last-owner rule).
     */
    public const OWNER = 'owner';

    /**
     * @param array<string, list<string>>|null $roles Defaults to the configured roles.
     */
    public function __construct(protected ?array $roles = null)
    {
    }

    /**
     * Configured roles => permissions (role names lowercased).
     *
     * @return array<string, list<string>>
     */
    public function all(): array
    {
        $roles = $this->roles ?? (array) (setting('AuthOrganizations.roles') ?? config(AuthOrganizations::class)->roles);
        $out   = [];

        foreach ($roles as $role => $permissions) {
            $out[strtolower((string) $role)] = array_values(array_map(
                static fn ($permission): string => strtolower((string) $permission),
                (array) $permissions,
            ));
        }

        return $out;
    }

    /**
     * Whether the role is defined.
     */
    public function exists(string $role): bool
    {
        return array_key_exists(strtolower($role), $this->all());
    }

    /**
     * Normalises a role name, or null when it is not defined.
     */
    public function normalize(string $role): ?string
    {
        $role = strtolower(trim($role));

        return $this->exists($role) ? $role : null;
    }

    /**
     * The configured default role (falls back to `member`).
     */
    public function defaultRole(): string
    {
        $default = (string) (setting('AuthOrganizations.defaultRole') ?? 'member');

        return $this->normalize($default) ?? 'member';
    }

    /**
     * Whether `$role` grants at least one of `$permissions` (the same
     * any-of semantics as `User::can()`).
     */
    public function allows(string $role, string ...$permissions): bool
    {
        $granted = $this->all()[strtolower($role)] ?? [];

        foreach ($permissions as $permission) {
            if (self::matches(strtolower(trim($permission)), $granted)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Permission matching shared with the global RBAC semantics.
     *
     * @param list<string> $granted Lowercased granted names.
     */
    public static function matches(string $permission, array $granted): bool
    {
        if ($permission === '') {
            return false;
        }
        if (in_array('*', $granted, true) || in_array($permission, $granted, true)) {
            return true;
        }

        $dot = strpos($permission, '.');

        return $dot !== false && in_array(substr($permission, 0, $dot) . '.*', $granted, true);
    }
}
