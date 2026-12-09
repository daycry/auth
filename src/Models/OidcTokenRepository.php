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

namespace Daycry\Auth\Models;

use CodeIgniter\Database\BaseConnection;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\OidcAuthorizationCode;
use Daycry\Auth\Entities\OidcRefreshToken;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Interfaces\OidcTokenRepositoryInterface;
use Throwable;

/**
 * Default storage of OpenID Connect authorization codes and refresh tokens
 * (`service('oidcTokenRepository')`).
 *
 * Codes and refresh tokens are 256-bit random values stored as SHA-256 hashes.
 * Single use is enforced with conditional UPDATEs, so exactly one concurrent
 * request can consume a code or rotate a refresh token.
 */
class OidcTokenRepository implements OidcTokenRepositoryInterface
{
    public function __construct(
        protected OidcAuthorizationCodeModel $codes,
        protected OidcRefreshTokenModel $refreshTokens,
    ) {
    }

    public function usesConnection(BaseConnection $db): bool
    {
        return $this->codes->builder()->db() === $db && $this->refreshTokens->builder()->db() === $db;
    }

    /**
     * {@inheritDoc}
     */
    public function createAuthorizationCode(
        int $clientId,
        int $userId,
        string $redirectUri,
        array $scopes,
        ?string $nonce,
        ?string $codeChallenge,
        ?int $authTime,
        array $amr,
        int $lifetime,
    ): string {
        $raw = $this->newToken();

        $ok = $this->codes->insert([
            'code_hash'      => hash('sha256', $raw),
            'oidc_client_id' => $clientId,
            'user_id'        => $userId,
            'redirect_uri'   => $redirectUri,
            'scopes'         => implode(' ', $scopes),
            'nonce'          => $nonce,
            'code_challenge' => $codeChallenge,
            'auth_time'      => $authTime,
            'amr'            => $amr === [] ? null : json_encode($amr, JSON_THROW_ON_ERROR),
            'expires_at'     => $this->at(max(1, $lifetime)),
        ]);
        if ($ok === false) {
            throw new DatabaseException('The authorization code could not be stored.');
        }

        return $raw;
    }

    /**
     * {@inheritDoc}
     */
    public function findAuthorizationCode(string $rawCode): ?OidcAuthorizationCode
    {
        if ($rawCode === '' || strlen($rawCode) > 512) {
            return null;
        }

        /** @var OidcAuthorizationCode|null $code */
        $code = $this->codes->where('code_hash', hash('sha256', $rawCode))->first();

        return $code;
    }

    /**
     * {@inheritDoc}
     */
    public function markAuthorizationCodeUsed(int $codeId, ?string $refreshFamily, string $accessTokenJti): bool
    {
        $builder = $this->codes->builder();
        $ok      = $builder->where('id', $codeId)->where('used_at')->update([
            'used_at'          => $this->at(0),
            'refresh_family'   => $refreshFamily,
            'access_token_jti' => $accessTokenJti,
        ]);
        if ($ok === false) {
            throw new DatabaseException('The authorization code could not be consumed.');
        }

        return $builder->db()->affectedRows() === 1;
    }

    /**
     * {@inheritDoc}
     */
    public function createRefreshToken(
        int $clientId,
        int $userId,
        array $scopes,
        ?int $authTime,
        array $amr,
        int $lifetime,
        int $familyLifetime,
        ?string $family = null,
    ): array {
        $family ??= bin2hex(random_bytes(16));
        $familyExpires = $this->at(max(1, $familyLifetime));
        $raw           = $this->storeRefreshToken([
            'family'            => $family,
            'oidc_client_id'    => $clientId,
            'user_id'           => $userId,
            'scopes'            => implode(' ', $scopes),
            'auth_time'         => $authTime,
            'amr'               => $amr === [] ? null : json_encode($amr, JSON_THROW_ON_ERROR),
            'family_expires_at' => $familyExpires,
        ], $lifetime);

        return ['token' => $raw[0], 'family' => $family];
    }

    /**
     * {@inheritDoc}
     */
    public function findRefreshToken(string $rawToken): ?OidcRefreshToken
    {
        if ($rawToken === '' || strlen($rawToken) > 512) {
            return null;
        }

        /** @var OidcRefreshToken|null $token */
        $token = $this->refreshTokens->where('token_hash', hash('sha256', $rawToken))->first();

        return $token;
    }

    /**
     * {@inheritDoc}
     */
    public function rotateRefreshToken(OidcRefreshToken $current, int $lifetime): ?string
    {
        $db = $this->refreshTokens->builder()->db();
        $db->transBegin();

        try {
            $builder = $this->refreshTokens->builder();
            $ok      = $builder->where('id', $current->id)->where('revoked_at')->update(['revoked_at' => $this->at(0)]);
            if ($ok === false) {
                throw new DatabaseException('Refresh-token rotation failed.');
            }
            if ($db->affectedRows() !== 1) {
                $db->transRollback();

                return null;
            }

            [$raw, $newId] = $this->storeRefreshToken([
                'family'            => $current->family,
                'oidc_client_id'    => $current->oidc_client_id,
                'user_id'           => $current->user_id,
                'scopes'            => implode(' ', $current->scopeList()),
                'auth_time'         => $current->auth_time,
                'amr'               => $current->amrList() === [] ? null : json_encode($current->amrList(), JSON_THROW_ON_ERROR),
                'family_expires_at' => $current->family_expires_at->format('Y-m-d H:i:s'),
            ], $lifetime);

            $this->refreshTokens->builder()->where('id', $current->id)->update(['replaced_by' => $newId]);

            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Refresh-token rotation could not commit.');
            }

            return $raw;
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }
    }

    /**
     * {@inheritDoc}
     */
    public function revokeRefreshFamily(string $family): int
    {
        if ($family === '') {
            return 0;
        }

        return $this->revokeWhere(['family' => $family]);
    }

    /**
     * {@inheritDoc}
     */
    public function revokeForUser(int $userId, ?int $clientId = null): int
    {
        $where = ['user_id' => $userId];
        if ($clientId !== null) {
            $where['oidc_client_id'] = $clientId;
        }

        return $this->revokeWhere($where);
    }

    /**
     * {@inheritDoc}
     */
    public function revokeForClient(int $clientId): int
    {
        return $this->revokeWhere(['oidc_client_id' => $clientId]);
    }

    /**
     * {@inheritDoc}
     */
    public function deleteForUser(int $userId): void
    {
        $this->codes->builder()->where('user_id', $userId)->delete();
        $this->refreshTokens->builder()->where('user_id', $userId)->delete();
    }

    /**
     * {@inheritDoc}
     */
    public function purgeExpired(): int
    {
        $now     = $this->at(0);
        $builder = $this->codes->builder();
        $count   = 0;
        if ($builder->db()->tableExists($builder->getTable())) {
            if (! $builder->where('expires_at <=', $now)->delete()) {
                throw new DatabaseException('Expired OIDC authorization codes could not be purged.');
            }
            $count = $builder->db()->affectedRows();
        }

        // Rotated tokens are kept until their family expires: a replay of an
        // old token must still be recognised and revoke the family.
        $builder = $this->refreshTokens->builder();
        if ($builder->db()->tableExists($builder->getTable())) {
            if (! $builder->where('family_expires_at <=', $now)->delete()) {
                throw new DatabaseException('Expired OIDC refresh tokens could not be purged.');
            }
            $count += $builder->db()->affectedRows();
        }

        return $count;
    }

    /**
     * Inserts a refresh token valid for `$lifetime` seconds, capped at the
     * family expiry already present in `$row`.
     *
     * @param array<string, mixed> $row
     *
     * @return array{0: string, 1: int} Raw token and row id.
     */
    protected function storeRefreshToken(array $row, int $lifetime): array
    {
        $raw     = $this->newToken();
        $expires = $this->at(max(1, $lifetime));
        if ($expires > (string) $row['family_expires_at']) {
            $expires = (string) $row['family_expires_at'];
        }

        $id = $this->refreshTokens->insert($row + [
            'token_hash' => hash('sha256', $raw),
            'expires_at' => $expires,
        ]);
        if ($id === false) {
            throw new DatabaseException('The refresh token could not be stored.');
        }

        return [$raw, (int) $id];
    }

    /**
     * Revokes the still-active refresh tokens matching `$where`.
     *
     * @param array<string, int|string> $where
     */
    protected function revokeWhere(array $where): int
    {
        $builder = $this->refreshTokens->builder();
        $ok      = $builder->where($where)->where('revoked_at')->update(['revoked_at' => $this->at(0)]);
        if ($ok === false) {
            throw new DatabaseException('Refresh tokens could not be revoked.');
        }

        return $builder->db()->affectedRows();
    }

    /**
     * A 256-bit random token, base64url encoded (43 characters).
     */
    protected function newToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    /**
     * A database datetime `$seconds` from now.
     */
    protected function at(int $seconds): string
    {
        return Time::now()->addSeconds($seconds)->format('Y-m-d H:i:s');
    }
}
