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

namespace Daycry\Auth\Services;

use CodeIgniter\Events\Events;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Config\AuthLdap;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserIdentity;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Exceptions\LdapException;
use Daycry\Auth\Interfaces\LdapAuthenticatorInterface;
use Daycry\Auth\Interfaces\LdapConnectionInterface;
use Daycry\Auth\Interfaces\UserProvisioningInterface;
use Daycry\Auth\Libraries\UserProvisioning;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Services\Configuration\ConfigurationSecrets;
use Daycry\Auth\Services\Configuration\ConfigurationSettingsHandler;
use Throwable;

/**
 * LDAP / Active Directory password source (see docs/23-ldap.md).
 *
 * Flow: service-account search with the escaped login → exactly one entry →
 * bind as that DN with the submitted password (never an empty one) → map
 * attributes → find the account linked to the entry (identity `ldap`,
 * `secret` = `guid:<id>` or `dn:<dn>`), link/provision it → sync mapped
 * groups. Any error fails closed and is logged without credentials.
 *
 * Events: `ldap-login` ($user, $dn) after a successful directory bind,
 * `ldap-user-provisioned` ($user) on JIT creation.
 */
class LdapAuthenticator implements LdapAuthenticatorInterface
{
    /**
     * {@inheritDoc}
     */
    public function isEnabled(): bool
    {
        return $this->config()->enabled;
    }

    /**
     * {@inheritDoc}
     */
    public function handles(array $credentials, ?User $localUser): bool
    {
        if (! $this->isEnabled() || $this->loginFrom($credentials) === null) {
            return false;
        }

        if (! $localUser instanceof User) {
            return true;
        }

        return $this->isLdapManaged($localUser) || ! $this->config()->fallbackToLocal;
    }

    /**
     * {@inheritDoc}
     */
    public function authenticate(array $credentials, string $password, ?User $localUser): ?User
    {
        $login = $this->loginFrom($credentials);

        // An empty password would be an unauthenticated bind, which many
        // directories accept as anonymous: never let it reach bind().
        if ($login === null || $password === '' || ! $this->isEnabled()) {
            return null;
        }

        $connection = $this->connection();

        try {
            $connection->connect();
            $this->bindServiceAccount($connection);

            $config  = $this->config();
            $entries = $connection->search($config->baseDn, $this->buildFilter($login), $this->requestedAttributes(), 2);

            if (count($entries) !== 1 || ! is_string($entries[0]['dn'] ?? null) || $entries[0]['dn'] === '') {
                return null;
            }

            $entry = $entries[0];
            $dn    = (string) $entry['dn'];

            if (! $connection->bind($dn, $password)) {
                return null;
            }

            $user = $this->resolveLocalUser($entry, $localUser);

            if (! $user instanceof User) {
                return null;
            }

            $this->syncGroups($user, $entry);

            Events::trigger('ldap-login', $user, $dn);

            return $user;
        } catch (Throwable $e) {
            log_message('error', 'LDAP sign-in failed: {message}', ['message' => $e->getMessage()]);

            return null;
        } finally {
            $connection->close();
        }
    }

    /**
     * {@inheritDoc}
     */
    public function lookup(string $login): array
    {
        $connection = $this->connection();

        try {
            $connection->connect();
            $this->bindServiceAccount($connection);

            $entries = $connection->search($this->config()->baseDn, $this->buildFilter($login), $this->requestedAttributes(), 2);

            if (count($entries) !== 1) {
                return ['count' => count($entries)];
            }

            $entry      = $entries[0];
            $attributes = [];

            foreach (array_keys($this->config()->attributes) as $field) {
                $value              = $this->firstValue($entry, $field);
                $attributes[$field] = $field === 'guid' && $value !== null ? $this->entryReference($entry) : $value;
            }

            $map      = array_change_key_case($this->config()->groupMap, CASE_LOWER);
            $memberOf = array_map(strtolower(...), $this->values($entry, strtolower($this->config()->groupAttribute)));

            return [
                'count'      => 1,
                'dn'         => $this->dnOf($entry),
                'attributes' => $attributes,
                'groups'     => array_values(array_unique(array_intersect_key($map, array_flip($memberOf)))),
            ];
        } finally {
            $connection->close();
        }
    }

    /**
     * {@inheritDoc}
     */
    public function isLdapManaged(User $user): bool
    {
        return $user->id !== null
            && $this->identityModel()->getIdentityByType($user, IdentityType::LDAP->value) instanceof UserIdentity;
    }

    /**
     * Builds the search filter with the RFC 4515-escaped login.
     */
    public function buildFilter(string $login): string
    {
        $escaped = function_exists('ldap_escape')
            ? ldap_escape($login, '', LDAP_ESCAPE_FILTER)
            : str_replace(['\\', '*', '(', ')', "\x00"], ['\5c', '\2a', '\28', '\29', '\00'], $login);

        return str_replace('{login}', $escaped, $this->config()->userFilter);
    }

    /**
     * The login value: the first configured credential field present.
     *
     * @param array<string, mixed> $credentials
     */
    protected function loginFrom(array $credentials): ?string
    {
        foreach ($this->config()->credentialFields as $field) {
            $value = $credentials[$field] ?? null;

            if (is_string($value) && trim($value) !== '' && strlen($value) <= 255) {
                return trim($value);
            }
        }

        return null;
    }

    /**
     * Binds the service account (or keeps an anonymous search when no DN is
     * configured).
     *
     * @throws LdapException
     */
    protected function bindServiceAccount(LdapConnectionInterface $connection): void
    {
        $config = $this->config();

        if ($config->bindDn === '') {
            return;
        }

        $password = config(AuthAdmin::class)->enabled && ConfigurationSettingsHandler::installed()
            ? (string) setting(ConfigurationSecrets::LDAP_BIND_PASSWORD)
            : $config->bindPassword;
        if ($password === '') {
            throw LdapException::forConfiguration('bindDn is set but bindPassword is empty (unauthenticated bind refused)');
        }

        if (! $connection->bind($config->bindDn, $password)) {
            throw LdapException::forConfiguration('the service account bind was rejected');
        }
    }

    /**
     * The account linked to $entry; links or provisions it when allowed.
     *
     * @param array<string, list<string>|string> $entry
     */
    protected function resolveLocalUser(array $entry, ?User $localUser): ?User
    {
        $reference = $this->entryReference($entry);
        $email     = $this->firstValue($entry, 'email');
        $identity  = $this->identityModel()
            ->where('type', IdentityType::LDAP->value)
            ->where('secret', $reference)
            ->first();

        if ($identity instanceof UserIdentity) {
            $user = auth()->getProvider()->findById($identity->user_id);

            if ($user instanceof User) {
                $this->refreshIdentity($identity, $entry);
                $this->refreshEmail($user, $email);
            }

            return $user;
        }

        // A local account not linked yet: only in directory-only mode, and
        // only when its e-mail is the directory e-mail.
        if ($localUser instanceof User) {
            if ($this->config()->fallbackToLocal || $this->isLdapManaged($localUser)
                                                 || $email === null || strcasecmp((string) $localUser->email, $email) !== 0) {
                return null;
            }

            $this->linkIdentity($localUser, $reference, $entry);

            return $localUser;
        }

        if (! $this->config()->jitProvisioning) {
            return null;
        }

        return $this->provision($entry, $reference, $email);
    }

    /**
     * Creates the local account (password-less e-mail identity) for $entry.
     *
     * @param array<string, list<string>|string> $entry
     */
    protected function provision(array $entry, string $reference, ?string $email): ?User
    {
        $provider = auth()->getProvider();

        if (! $provider instanceof UserProvisioningInterface) {
            log_message('error', 'LDAP JIT provisioning requires Auth::$userProvider to implement ' . UserProvisioningInterface::class . '.');

            return null;
        }

        if ($email !== null && ($email === '' || $provider->findByCredentials(['email' => $email]) instanceof User)) {
            // The e-mail already belongs to an unlinked local account.
            return null;
        }

        $user = $provider->createUserEntity([
            'username' => $this->availableUsername($this->firstValue($entry, 'username') ?? (string) strstr((string) $email, '@', true)),
            'active'   => 1,
        ]);

        if ($email !== null) {
            $user->email    = $email;
            $user->password = '';
        }

        $user = UserProvisioning::transaction(function () use ($provider, $user, $reference, $entry): User {
            $created = $provider->createUser($user);
            $this->linkIdentity($created, $reference, $entry);

            return $created;
        });

        service('auditLogger')->record(AuditLogger::EVENT_LDAP_PROVISIONED, (int) $user->id, ['dn' => $this->dnOf($entry)]);
        Events::trigger('ldap-user-provisioned', $user);

        return $user;
    }

    /**
     * Applies `AuthLdap::$groupMap`: adds mapped groups present in the
     * directory, removes mapped groups no longer present. Unknown local
     * groups are skipped (logged); unmapped groups are never touched.
     *
     * @param array<string, list<string>|string> $entry
     */
    protected function syncGroups(User $user, array $entry): void
    {
        $map = array_change_key_case($this->config()->groupMap, CASE_LOWER);

        if ($map === []) {
            return;
        }

        $memberOf = array_map(strtolower(...), $this->values($entry, strtolower($this->config()->groupAttribute)));
        $wanted   = array_values(array_unique(array_map(strtolower(...), array_values(array_intersect_key($map, array_flip($memberOf))))));
        $managed  = array_values(array_unique(array_map(strtolower(...), array_values($map))));
        $current  = array_map(strtolower(...), $user->getGroups() ?? []);

        $added   = [];
        $removed = array_values(array_diff(array_intersect($managed, $current), $wanted));

        foreach (array_diff($wanted, $current) as $group) {
            try {
                $user->addGroup($group);
                $added[] = $group;
            } catch (Throwable $e) {
                log_message('warning', 'LDAP group mapping skipped "{group}": {message}', ['group' => $group, 'message' => $e->getMessage()]);
            }
        }

        if ($removed !== []) {
            $user->removeGroup(...$removed);
        }

        if ($added !== [] || $removed !== []) {
            service('auditLogger')->record(AuditLogger::EVENT_LDAP_GROUPS_SYNCED, (int) $user->id, ['added' => $added, 'removed' => $removed]);
        }
    }

    /**
     * Stable identity reference: `guid:<hex|uuid>` when the guid attribute is
     * present, otherwise `dn:<lower-cased DN>` (hashed when too long).
     *
     * @param array<string, list<string>|string> $entry
     */
    protected function entryReference(array $entry): string
    {
        $guid = $this->firstValue($entry, 'guid');

        if ($guid !== null) {
            return 'guid:' . (preg_match('/\A[0-9A-Za-z-]+\z/', $guid) === 1 ? strtolower($guid) : bin2hex($guid));
        }

        $dn = strtolower($this->dnOf($entry));

        return strlen($dn) <= 250 ? 'dn:' . $dn : 'dnh:' . hash('sha256', $dn);
    }

    /**
     * @param array<string, list<string>|string> $entry
     */
    protected function linkIdentity(User $user, string $reference, array $entry): void
    {
        $this->identityModel()->insert([
            'user_id' => $user->id,
            'type'    => IdentityType::LDAP->value,
            'secret'  => $reference,
            'name'    => mb_substr($this->dnOf($entry), 0, 255),
        ]);
    }

    /**
     * Keeps the stored DN current (entries can be moved/renamed).
     *
     * @param array<string, list<string>|string> $entry
     */
    protected function refreshIdentity(UserIdentity $identity, array $entry): void
    {
        $dn = mb_substr($this->dnOf($entry), 0, 255);

        $this->identityModel()->builder()->where('id', $identity->id)->update([
            'name'         => $dn,
            'last_used_at' => date('Y-m-d H:i:s'),
        ]);
    }

    /**
     * Follows an e-mail change in the directory when the new address is free.
     */
    protected function refreshEmail(User $user, ?string $email): void
    {
        if ($email === null || $email === '' || strcasecmp((string) $user->email, $email) === 0) {
            return;
        }

        $identityModel = $this->identityModel();
        $identity      = $identityModel->getIdentityByType($user, IdentityType::EMAIL_PASSWORD->value);

        if (! $identity instanceof UserIdentity
            || $identityModel->getIdentityBySecret(IdentityType::EMAIL_PASSWORD->value, $email) instanceof UserIdentity) {
            return;
        }

        $identityModel->builder()->where('id', $identity->id)->update(['secret' => $email]);
        $user->email = $email;
    }

    /**
     * A username based on $candidate that no other account uses.
     */
    protected function availableUsername(string $candidate): string
    {
        $base = substr((string) preg_replace('/[^a-z0-9._-]/', '', strtolower($candidate)), 0, 24);
        $base = $base === '' ? 'ldap' : $base;

        $users    = auth()->getProvider();
        $username = $base;

        while ($users->findByCredentials(['username' => $username]) instanceof User) {
            $username = $base . '_' . bin2hex(random_bytes(2));
        }

        return $username;
    }

    /**
     * Directory attributes requested in the search.
     *
     * @return list<string>
     */
    protected function requestedAttributes(): array
    {
        $attributes   = array_values(array_filter($this->config()->attributes, static fn (string $a): bool => $a !== ''));
        $attributes[] = $this->config()->groupAttribute;

        return array_values(array_unique(array_filter($attributes, static fn (string $a): bool => $a !== '')));
    }

    /**
     * First value of the directory attribute mapped to local $field.
     *
     * @param array<string, list<string>|string> $entry
     */
    protected function firstValue(array $entry, string $field): ?string
    {
        $attribute = $this->config()->attributes[$field] ?? '';

        if ($attribute === '') {
            return null;
        }

        $value = $this->values($entry, strtolower($attribute))[0] ?? null;

        return $value === null || $value === '' ? null : $value;
    }

    /**
     * @param array<string, list<string>|string> $entry
     *
     * @return list<string>
     */
    protected function values(array $entry, string $attribute): array
    {
        $values = $entry[$attribute] ?? [];

        return is_array($values) ? array_map(strval(...), $values) : [$values];
    }

    /**
     * @param array<string, list<string>|string> $entry
     */
    protected function dnOf(array $entry): string
    {
        return is_string($entry['dn'] ?? null) ? $entry['dn'] : '';
    }

    protected function connection(): LdapConnectionInterface
    {
        return service('ldapConnection');
    }

    protected function config(): AuthLdap
    {
        /** @var AuthLdap */
        return config('AuthLdap');
    }

    protected function identityModel(): UserIdentityModel
    {
        /** @var UserIdentityModel */
        return model(UserIdentityModel::class);
    }
}
