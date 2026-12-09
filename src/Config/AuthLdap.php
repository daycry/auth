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

namespace Daycry\Auth\Config;

use CodeIgniter\Config\BaseConfig;

/**
 * LDAP / Active Directory sign-in (opt-in). See docs/23-ldap.md.
 *
 * The directory becomes a credential source for `Session::check()/attempt()`
 * when the login form submits `email` or `username`: the user is searched
 * with the service account, then the found DN is bound with the submitted
 * password. Lockout, bans, post-login actions (2FA), device sessions and
 * events still apply.
 */
class AuthLdap extends BaseConfig
{
    /**
     * Master switch.
     */
    public bool $enabled = false;

    /**
     * Directory servers, tried in order (host names or IPs, no scheme).
     *
     * @var list<string>
     */
    public array $hosts = [];

    /**
     * 636 for `ldaps`, 389 for `starttls`.
     */
    public int $port = 636;

    /**
     * Transport security: `ldaps` (TLS from the first byte) or `starttls`
     * (upgrade on 389). Anything else is plaintext and refused unless
     * $allowInsecure is true.
     */
    public string $encryption = 'ldaps';

    /**
     * Allows a plaintext connection (passwords would cross the network in
     * clear). Only for local development against a test directory.
     */
    public bool $allowInsecure = false;

    /**
     * CA bundle used to verify the server certificate (null = system default).
     */
    public ?string $caCertFile = null;

    /**
     * Require a valid server certificate. Never disable in production.
     */
    public bool $verifyCertificate = true;

    /**
     * Network and operation timeout, in seconds.
     */
    public int $timeout = 5;

    /**
     * Search base, e.g. `ou=People,dc=example,dc=com`.
     */
    public string $baseDn = '';

    /**
     * Service account used for the user search. Empty DN = anonymous search;
     * a DN with an empty password is refused (it would be an unauthenticated bind).
     */
    public string $bindDn = '';

    public string $bindPassword = '';

    /**
     * Search filter; `{login}` is replaced by the submitted e-mail/username,
     * escaped with `ldap_escape(..., LDAP_ESCAPE_FILTER)`. Must match exactly
     * one entry.
     */
    public string $userFilter = '(&(objectClass=person)(|(mail={login})(sAMAccountName={login})))';

    /**
     * Login form fields that are looked up in the directory.
     *
     * @var list<string>
     */
    public array $credentialFields = ['email', 'username'];

    /**
     * Local attribute => directory attribute. `guid` is the stable entry id
     * (`objectGUID` on Active Directory, `entryUUID` on OpenLDAP); when it is
     * missing the DN is used.
     *
     * @var array<string, string>
     */
    public array $attributes = [
        'email'       => 'mail',
        'username'    => 'sAMAccountName',
        'displayName' => 'displayName',
        'guid'        => 'objectGUID',
    ];

    /**
     * Multi-valued attribute holding the entry's group DNs.
     */
    public string $groupAttribute = 'memberOf';

    /**
     * Directory group DN => local RBAC group, applied on every LDAP login:
     * mapped groups present in the directory are added, mapped groups no
     * longer present are removed. Unmapped local groups are never touched.
     *
     * @var array<string, string>
     */
    public array $groupMap = [];

    /**
     * Create the local account on the first successful directory login.
     * When false, only accounts already linked to the directory can sign in.
     */
    public bool $jitProvisioning = false;

    /**
     * Local accounts that are NOT linked to the directory keep signing in
     * with their local password. When false the directory is the only
     * password source: a local account whose e-mail matches the directory
     * entry is linked on its first successful directory login, and other
     * local passwords are refused.
     */
    public bool $fallbackToLocal = true;
}
