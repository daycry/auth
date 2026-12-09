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

namespace Daycry\Auth\Interfaces;

use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\LdapException;

/**
 * LDAP / Active Directory as a password source for the session
 * authenticator (`service('ldapAuthenticator')`).
 */
interface LdapAuthenticatorInterface
{
    /**
     * Whether LDAP sign-in is enabled (`AuthLdap::$enabled`).
     */
    public function isEnabled(): bool;

    /**
     * Whether these credentials must be checked against the directory
     * instead of a local password. $localUser is the account the identifier
     * fields resolve to locally (null when none).
     *
     * @param array<string, mixed> $credentials Identifier fields (no password)
     */
    public function handles(array $credentials, ?User $localUser): bool;

    /**
     * Searches the entry, binds as it with $password, then provisions or
     * updates the local account and synchronizes its mapped groups. Returns
     * the local user, or null on any failure (fails closed; never binds with
     * an empty password).
     *
     * @param array<string, mixed> $credentials Identifier fields (no password)
     */
    public function authenticate(array $credentials, string $password, ?User $localUser): ?User;

    /**
     * Diagnostics (no user bind, no password): connects, binds the service
     * account and searches $login. Returns `count`, and for a single match
     * `dn`, the mapped `attributes` and the local `groups` it maps to.
     *
     * @return array{count: int, dn?: string, attributes?: array<string, string|null>, groups?: list<string>}
     *
     * @throws LdapException On configuration or directory errors
     */
    public function lookup(string $login): array;

    /**
     * Whether $user is linked to the directory (its password lives there).
     */
    public function isLdapManaged(User $user): bool;
}
