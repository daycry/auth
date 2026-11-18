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

namespace Daycry\Auth\Exceptions;

use CodeIgniter\Exceptions\RuntimeException;

/**
 * LDAP configuration or directory error. Messages never contain passwords.
 */
class LdapException extends RuntimeException
{
    public static function forInsecureConnection(): self
    {
        return new self('Refusing a plaintext LDAP connection: set AuthLdap::$encryption to "ldaps" or "starttls" (or $allowInsecure = true for local development only).');
    }

    public static function forMissingExtension(): self
    {
        return new self('LDAP sign-in requires the PHP ldap extension (ext-ldap).');
    }

    public static function forConfiguration(string $detail): self
    {
        return new self('Invalid LDAP configuration: ' . $detail);
    }

    public static function forDirectory(string $detail): self
    {
        return new self('LDAP directory error: ' . $detail);
    }
}
