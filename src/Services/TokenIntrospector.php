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

use CodeIgniter\I18n\Time;
use DateTimeInterface;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Interfaces\JWTAdapterInterface;
use Daycry\Auth\Interfaces\JWTClaimsAdapterInterface;
use Daycry\Auth\Interfaces\TokenIntrospectorInterface;
use Daycry\Auth\Models\UserIdentityModel;
use Throwable;

/**
 * RFC 7662 introspection of the tokens this library issues: personal access
 * tokens, JWT access tokens and JWT refresh tokens.
 *
 * The checks mirror the authenticators (revocation, inactivity, expiry,
 * `token_version`, ban, mandatory-MFA assurance, DPoP requirement) so that a
 * token reported active is one the library itself would accept. Every
 * negative outcome collapses to exactly `{"active": false}`.
 */
class TokenIntrospector implements TokenIntrospectorInterface
{
    /**
     * Longest token accepted for a lookup.
     */
    public const MAX_TOKEN_LENGTH = 16384;

    /**
     * {@inheritDoc}
     */
    public function introspect(string $token, ?string $tokenTypeHint = null): array
    {
        if ($token === '' || strlen($token) > self::MAX_TOKEN_LENGTH) {
            return $this->inactive();
        }

        try {
            foreach ($this->lookupOrder($token, $tokenTypeHint) as $type) {
                $result = match ($type) {
                    'jwt'           => $this->introspectJwt($token),
                    'access_token'  => $this->introspectAccessToken($token),
                    'refresh_token' => $this->introspectRefreshToken($token),
                };

                if ($result !== null) {
                    return $result;
                }
            }
        } catch (Throwable $e) {
            log_message('warning', 'Token introspection failed: {message}', ['message' => $e->getMessage()]);
        }

        return $this->inactive();
    }

    /**
     * JWTs are recognised by shape; opaque tokens follow the hint.
     *
     * @return list<string>
     */
    protected function lookupOrder(string $token, ?string $hint): array
    {
        if (substr_count($token, '.') === 2) {
            return ['jwt'];
        }

        return $hint === 'refresh_token'
            ? ['refresh_token', 'access_token']
            : ['access_token', 'refresh_token'];
    }

    /**
     * Personal access token (`X-API-KEY`).
     *
     * @return array<string, mixed>|null
     */
    protected function introspectAccessToken(string $token): ?array
    {
        $identity = service('accessTokenRepository')->getAccessTokenByRawTokenWithUser($token);
        if ($identity === null) {
            return null;
        }

        $user = $identity->user();
        if (! $user instanceof User || $user->isBanned()) {
            return null;
        }

        $lastUsed = $this->timestamp($identity->last_used_at);
        $lifetime = (int) setting('AuthSecurity.unusedAccessTokenLifetime');
        if ($lastUsed !== null && $lastUsed < Time::now()->getTimestamp() - $lifetime) {
            return null;
        }

        $expires = $this->timestamp($identity->expires);
        if ($expires !== null && $expires <= Time::now()->getTimestamp()) {
            return null;
        }

        $scopes = is_array($identity->scopes) ? array_values(array_filter($identity->scopes, is_string(...))) : [];

        return $this->active($user, 'Bearer', $this->timestamp($identity->created_at), $expires, implode(' ', $scopes), null);
    }

    /**
     * JWT refresh token (opaque, stored as SHA-256).
     *
     * @return array<string, mixed>|null
     */
    protected function introspectRefreshToken(string $token): ?array
    {
        $identity = $this->identityModel()->getIdentityBySecret(IdentityType::JWT_REFRESH->value, $token);
        if ($identity === null || $identity->revoked_at !== null) {
            return null;
        }

        $expires = $this->timestamp($identity->expires);
        if ($expires === null || $expires <= Time::now()->getTimestamp()) {
            return null;
        }

        $user = auth()->getProvider()->findById($identity->user_id);
        if (! $user instanceof User || $user->isBanned()) {
            return null;
        }

        $extra = json_decode((string) $identity->extra, true);
        $jkt   = is_array($extra) && is_string($extra['dpop_jkt'] ?? null) ? $extra['dpop_jkt'] : null;

        return $this->active($user, 'refresh_token', $this->timestamp($identity->created_at), $expires, null, $jkt);
    }

    /**
     * JWT access token minted by `JwtController`.
     *
     * @return array<string, mixed>|null
     */
    protected function introspectJwt(string $token): ?array
    {
        $adapter = $this->jwtAdapter();
        $payload = $adapter->decode($token);

        $data   = is_array($payload) || is_object($payload) ? (array) $payload : ['uid' => $payload];
        $userId = $data['uid'] ?? null;
        if (! is_int($userId) && ! is_string($userId)) {
            return null;
        }

        $user = auth()->getProvider()->findById($userId);
        if (! $user instanceof User || $user->isBanned()) {
            return null;
        }

        if (array_key_exists('tv', $data) && (int) ($user->token_version ?? 0) !== (int) $data['tv']) {
            return null;
        }

        if (service('mfaPolicy')->requires($user) && ($data['mfa'] ?? false) !== true) {
            return null;
        }

        $cnf = $data['cnf'] ?? null;
        $cnf = is_object($cnf) ? (array) $cnf : $cnf;
        $jkt = is_array($cnf) && is_string($cnf['jkt'] ?? null) && $cnf['jkt'] !== '' ? $cnf['jkt'] : null;

        $dpop = (array) (setting('AuthSecurity.dpop') ?? []);
        if ($jkt === null && ! empty($dpop['enabled']) && ! empty($dpop['required'])) {
            return null;
        }

        $claims = $adapter instanceof JWTClaimsAdapterInterface ? $adapter->claims($token) : [];

        return $this->active(
            $user,
            $jkt === null ? 'Bearer' : 'DPoP',
            is_int($claims['iat'] ?? null) ? $claims['iat'] : null,
            is_int($claims['exp'] ?? null) ? $claims['exp'] : null,
            null,
            $jkt,
        );
    }

    /**
     * Builds an active response (only non-empty members).
     *
     * @return array<string, mixed>
     */
    protected function active(User $user, string $tokenType, ?int $iat, ?int $exp, ?string $scope, ?string $jkt): array
    {
        $response = ['active' => true];

        if ($scope !== null && $scope !== '') {
            $response['scope'] = $scope;
        }
        if (is_string($user->uuid ?? null) && $user->uuid !== '') {
            $response['sub'] = $user->uuid;
        }
        if ($exp !== null) {
            $response['exp'] = $exp;
        }
        if ($iat !== null) {
            $response['iat'] = $iat;
        }
        $response['token_type'] = $tokenType;
        if (is_string($user->username ?? null) && $user->username !== '') {
            $response['username'] = $user->username;
        }
        if ($jkt !== null) {
            $response['cnf'] = ['jkt' => $jkt];
        }

        return $response;
    }

    /**
     * The one and only inactive response.
     *
     * @return array{active: false}
     */
    protected function inactive(): array
    {
        return ['active' => false];
    }

    /**
     * The configured JWT adapter (`Auth::$jwtAdapter`).
     */
    protected function jwtAdapter(): JWTAdapterInterface
    {
        $class = setting('Auth.jwtAdapter');

        return new $class();
    }

    /**
     * Identity storage for refresh tokens.
     */
    protected function identityModel(): UserIdentityModel
    {
        /** @var UserIdentityModel */
        return model(UserIdentityModel::class);
    }

    private function timestamp(mixed $value): ?int
    {
        if ($value instanceof DateTimeInterface) {
            return $value->getTimestamp();
        }
        if (is_string($value) && $value !== '') {
            $time = strtotime($value);

            return $time === false ? null : $time;
        }

        return null;
    }
}
