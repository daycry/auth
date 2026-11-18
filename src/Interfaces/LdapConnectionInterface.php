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

/**
 * Low-level LDAP connection (`service('ldapConnection')`). Each
 * authentication calls connect() ... close(). Implementations must refuse plaintext
 * connections unless `AuthLdap::$allowInsecure` is true.
 */
interface LdapConnectionInterface
{
    /**
     * Opens the connection (and negotiates TLS).
     *
     * @throws \Daycry\Auth\Exceptions\LdapException On configuration or network errors
     */
    public function connect(): void;

    /**
     * Simple bind. Returns false on invalid credentials. Callers never pass
     * an empty password (that would be an unauthenticated/anonymous bind).
     *
     * @throws \Daycry\Auth\Exceptions\LdapException On errors other than invalid credentials
     */
    public function bind(string $dn, string $password): bool;

    /**
     * Subtree search. Each entry is `['dn' => string, '<attribute lowercased>' => list<string>]`.
     *
     * @param list<string> $attributes
     *
     * @return list<array<string, list<string>|string>>
     *
     * @throws \Daycry\Auth\Exceptions\LdapException
     */
    public function search(string $baseDn, string $filter, array $attributes, int $sizeLimit = 2): array;

    /**
     * Closes the connection (idempotent).
     */
    public function close(): void;
}
