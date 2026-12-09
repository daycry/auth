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

use Config\Database;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Traits\Activatable;
use Daycry\Auth\Traits\Authorizable;
use Daycry\Auth\Traits\Bannable;
use Daycry\Auth\Traits\HasAccessTokens;
use Daycry\Auth\Traits\HasConsents;
use Daycry\Auth\Traits\HasDeviceSessions;
use Daycry\Auth\Traits\HasHmacTokens;
use Daycry\Auth\Traits\HasSmsTwoFactor;
use Daycry\Auth\Traits\HasOrganizations;
use Daycry\Auth\Traits\HasTotp;
use Daycry\Auth\Traits\HasWebAuthn;
use Daycry\Auth\Traits\Resettable;

class User extends Entity
{
    use Authorizable;
    use Bannable;
    use Activatable;
    use Resettable;
    use HasAccessTokens;
    use HasDeviceSessions;
    use HasTotp;
    use HasWebAuthn;
    use HasHmacTokens;
    use HasSmsTwoFactor;
    use HasConsents;
    use HasOrganizations;

    /**
     * @var list<UserIdentity>|null
     */
    private ?array $identities = null;

    private ?string $email         = null;
    private ?string $password      = null;
    private ?string $password_hash = null;

    /**
     * @var         list<string>
     * @phpstan-var list<string>
     * @psalm-var list<string>
     */
    protected $dates = [
        'created_at',
        'updated_at',
        'deleted_at',
        'last_active',
    ];

    /**
     * @var array<string, string>
     */
    protected $casts = [
        'id'          => '?integer',
        'active'      => 'int_bool',
        'permissions' => 'array',
        'groups'      => 'array',
    ];

    /**
     * Returns the first identity of the given $type for this user.
     *
     * @param string $type See IdentityType enum.
     */
    public function getIdentity(string $type): ?UserIdentity
    {
        $identities = $this->getIdentities($type);

        return count($identities) ? array_shift($identities) : null;
    }

    /**
     * Accessor method for this user's UserIdentity objects.
     * Will populate if they don't exist.
     *
     * @param string $type 'all' returns all identities.
     *
     * @return list<UserIdentity>
     */
    public function getIdentities(string $type = 'all'): array
    {
        $this->populateIdentities();

        if ($type === 'all') {
            return $this->identities;
        }

        $identities = [];

        foreach ($this->identities as $identity) {
            if ($identity->type === $type) {
                $identities[] = $identity;
            }
        }

        return $identities;
    }

    /**
     * ensures that all of the user's identities are loaded
     * into the instance for faster access later.
     */
    private function populateIdentities(): void
    {
        if ($this->identities === null) {
            /** @var UserIdentityModel $identityModel */
            $identityModel    = model(UserIdentityModel::class);
            $this->identities = $identityModel->getIdentities($this);
        }
    }

    public function setIdentities(array $identities): void
    {
        $this->identities = $identities;
    }

    /**
     * Returns the user's Email/Password identity.
     */
    public function getEmailIdentity(): ?UserIdentity
    {
        return $this->getIdentity(IdentityType::EMAIL_PASSWORD->value);
    }

    /**
     * Accessor method to grab the user's email address.
     * Will cache it in $this->email, since it has
     * to hit the database the first time to get it, most likely.
     */
    public function getEmail(): ?string
    {
        $this->email ??= $this->getEmailIdentity()->secret ?? null;

        return $this->email;
    }

    /**
     * The EMAIL_PASSWORD identity `secret` (the email) is stored lowercase so
     * the login lookup can match case-insensitively against the unique index
     * (eventually without an SQL `LOWER()` wrapper). Normalizing at write keeps
     * reads of existing rows unaffected.
     */
    public function setEmail(string $email): void
    {
        $this->email = strtolower($email);
    }

    /**
     * Usernames are stored lowercase so the login lookup can use the
     * unique index directly (case-insensitive login without SQL LOWER()).
     */
    public function setUsername(?string $username): void
    {
        $this->attributes['username'] = $username === null ? null : strtolower($username);
    }

    public function getPassword(): ?string
    {
        return $this->password;
    }

    public function setPassword(string $password): User
    {
        $this->password = $password;

        return $this;
    }

    public function setPasswordHash(string $hash): User
    {
        $this->password_hash = $hash;

        return $this;
    }

    /**
     * Accessor method to grab the user's password hash.
     * Will cache it in $this->attributes, since it has
     * to hit the database the first time to get it, most likely.
     */
    public function getPasswordHash(): ?string
    {
        $this->password_hash ??= $this->getEmailIdentity()->secret2 ?? null;

        return $this->password_hash;
    }

    /**
     * Revokes every JWT already issued to this user: bumps the `token_version`
     * counter (atomically), so access tokens minted under the previous version
     * fail validation, and soft-revokes all JWT refresh tokens — otherwise a
     * stolen refresh token would keep minting access tokens that carry the
     * *new* version. Use for "log out everywhere"; called automatically on ban
     * and password change. OpenID Connect provider refresh tokens are revoked
     * too. API access tokens (X-API-KEY) are not affected.
     */
    public function revokeIssuedTokens(): void
    {
        model(UserModel::class)->builder()
            ->where('id', $this->id)
            ->set('token_version', 'token_version + 1', false)
            ->update();

        // Reflect the bump on the in-memory entity.
        $this->token_version = (int) ($this->token_version ?? 0) + 1;

        service('jwtTokenRepository')->softRevokeAllRefreshTokens((int) $this->id, 'tokens_revoked');

        // Refresh tokens issued by the OpenID Connect provider, once migrated.
        $db    = Database::connect(setting('Auth.DBGroup'));
        $table = (string) (setting('Auth.tables')['oidc_refresh_tokens'] ?? 'auth_oidc_refresh_tokens');
        if ($db->tableExists($db->prefixTable($table), false)) {
            service('oidcTokenRepository')->revokeForUser((int) $this->id);
        }
    }
}
