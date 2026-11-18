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

namespace Daycry\Auth\Libraries\Oidc;

use CodeIgniter\I18n\Time;
use Daycry\Auth\Authentication\Actions\EmailActivator;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\OidcClaimsResolverInterface;

/**
 * Default claims resolver (`service('oidcClaimsResolver')`).
 *
 * Releases, for each granted scope, the claims listed in
 * `AuthIdentityProvider::$scopeClaims`. Override {@see claimValue()} (and bind
 * your subclass in `Config\Services`) to resolve custom claims.
 */
class OidcClaimsResolver implements OidcClaimsResolverInterface
{
    /**
     * Protocol claims a resolver can never set.
     *
     * @var list<string>
     */
    public const RESERVED = [
        'iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti', 'auth_time', 'nonce', 'acr',
        'amr', 'azp', 'at_hash', 'c_hash', 'sid', 'client_id', 'scope', 'cnf',
    ];

    /**
     * {@inheritDoc}
     */
    public function resolve(User $user, array $scopes, OidcClient $client): array
    {
        $claims = [];

        foreach ($scopes as $scope) {
            foreach ($this->claimsForScope($scope) as $claim) {
                if (array_key_exists($claim, $claims) || in_array($claim, self::RESERVED, true)) {
                    continue;
                }

                $value = $this->claimValue($claim, $user, $client);
                if ($value !== null) {
                    $claims[$claim] = $value;
                }
            }
        }

        return $claims;
    }

    /**
     * {@inheritDoc}
     */
    public function supportedClaims(): array
    {
        $claims = ['sub'];

        foreach ((array) (setting('AuthIdentityProvider.scopeClaims') ?? []) as $names) {
            foreach ((array) $names as $name) {
                if (is_string($name) && ! in_array($name, self::RESERVED, true)) {
                    $claims[] = $name;
                }
            }
        }

        return array_values(array_unique($claims));
    }

    /**
     * Claim names configured for a scope.
     *
     * @return list<string>
     */
    protected function claimsForScope(string $scope): array
    {
        $map = (array) (setting('AuthIdentityProvider.scopeClaims') ?? []);

        return array_values(array_filter((array) ($map[$scope] ?? []), is_string(...)));
    }

    /**
     * The value of one claim, or null to omit it.
     */
    protected function claimValue(string $claim, User $user, OidcClient $client): mixed
    {
        return match ($claim) {
            'preferred_username' => $this->nonEmpty($user->username ?? null),
            // Users have no display name column; custom user classes may add one.
            'name'           => $this->nonEmpty($user->name ?? null),
            'email'          => $this->nonEmpty($user->getEmail()),
            'email_verified' => $this->nonEmpty($user->getEmail()) === null ? null : $this->emailVerified($user),
            'updated_at'     => $this->timestamp($user->updated_at ?? null),
            default          => null,
        };
    }

    /**
     * Whether the user proved control of their e-mail address.
     *
     * The library records that proof only through the e-mail activation flow
     * (`EmailActivator` as the `register` action): `users.active` is set once
     * the code is confirmed. Without activation the address was never
     * verified here, so the claim is false. Override when your application
     * keeps its own verification evidence.
     */
    protected function emailVerified(User $user): bool
    {
        $action = setting('Auth.actions')['register'] ?? null;

        return is_string($action)
            && is_a($action, EmailActivator::class, true)
            && (bool) ($user->active ?? false);
    }

    private function nonEmpty(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }

    private function timestamp(mixed $value): ?int
    {
        if ($value instanceof Time) {
            return $value->getTimestamp();
        }
        if (is_string($value) && $value !== '') {
            return Time::parse($value)->getTimestamp();
        }

        return null;
    }
}
