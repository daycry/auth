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

namespace Daycry\Auth\Authentication\Services;

use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\ImpersonationException;
use Throwable;

/**
 * Who may impersonate whom (`AuthSecurity::$impersonation`).
 *
 * Session-level conditions (feature on, interactive sign-in, nesting, fresh
 * confirmation) are enforced by the Session authenticator; this class holds
 * the user-level rules. Override Session::createImpersonationPolicy() to
 * return a subclass with extra rules (tenancy, open support ticket...).
 */
class ImpersonationPolicy
{
    /**
     * The configuration merged over safe defaults.
     *
     * @return array{enabled: bool, permission: string, protectedGroups: list<string>, maxDuration: int, requireRecentConfirmation: bool}
     */
    public static function config(): array
    {
        $raw = setting('AuthSecurity.impersonation');
        $raw = is_array($raw) ? $raw : [];

        return [
            'enabled'                   => ($raw['enabled'] ?? false) === true,
            'permission'                => trim((string) ($raw['permission'] ?? 'users.impersonate')),
            'protectedGroups'           => array_values(array_filter((array) ($raw['protectedGroups'] ?? ['superadmin']), static fn ($group): bool => is_string($group) && $group !== '')),
            'maxDuration'               => max(60, (int) ($raw['maxDuration'] ?? 3600)),
            'requireRecentConfirmation' => ($raw['requireRecentConfirmation'] ?? true) !== false,
        ];
    }

    /**
     * Whether $user holds the configured impersonation permission.
     * A malformed permission name never grants anything.
     */
    public function mayImpersonate(User $user): bool
    {
        $permission = self::config()['permission'];

        if (! str_contains($permission, '.')) {
            return false;
        }

        try {
            return $user->can($permission);
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Why $impersonator may not become $target, or null when allowed.
     *
     * @return string|null One of the ImpersonationException reason codes
     */
    public function denial(User $impersonator, User $target): ?string
    {
        if ($target->id === null || (string) $target->id === (string) $impersonator->id) {
            return ImpersonationException::SELF;
        }

        if ($target->isBanned()) {
            return ImpersonationException::TARGET_BANNED;
        }

        $protected = self::config()['protectedGroups'];

        if (($protected !== [] && $target->inGroup(...$protected)) || $this->mayImpersonate($target)) {
            return ImpersonationException::TARGET_PROTECTED;
        }

        return null;
    }
}
