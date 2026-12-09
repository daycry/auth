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
use Daycry\Auth\Entities\OidcConsent;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Interfaces\OidcConsentRepositoryInterface;

/**
 * Default storage of OpenID Connect consents (`service('oidcConsentRepository')`).
 * At most one active consent exists per user and client.
 */
class OidcConsentRepository implements OidcConsentRepositoryInterface
{
    public function __construct(protected OidcConsentModel $model)
    {
    }

    public function usesConnection(BaseConnection $db): bool
    {
        return $this->model->builder()->db() === $db;
    }

    /**
     * {@inheritDoc}
     */
    public function findActive(int $userId, int $clientId): ?OidcConsent
    {
        /** @var OidcConsent|null $consent */
        $consent = $this->model->where('user_id', $userId)
            ->where('oidc_client_id', $clientId)
            ->where('revoked_at')
            ->orderBy('id', 'DESC')
            ->first();

        return $consent;
    }

    /**
     * {@inheritDoc}
     */
    public function grant(int $userId, int $clientId, array $scopes): void
    {
        $now      = Time::now()->format('Y-m-d H:i:s');
        $existing = $this->findActive($userId, $clientId);

        if ($existing instanceof OidcConsent) {
            $merged = array_values(array_unique(array_merge($existing->scopeList(), $scopes)));
            $this->model->update($existing->id, ['scopes' => implode(' ', $merged), 'granted_at' => $now]);

            return;
        }

        $ok = $this->model->insert([
            'user_id'        => $userId,
            'oidc_client_id' => $clientId,
            'scopes'         => implode(' ', array_values(array_unique($scopes))),
            'granted_at'     => $now,
        ]);
        if ($ok === false) {
            throw new DatabaseException('The consent could not be stored.');
        }
    }

    /**
     * {@inheritDoc}
     */
    public function revoke(int $userId, int $clientId): bool
    {
        $builder = $this->model->builder();
        $builder->where('user_id', $userId)->where('oidc_client_id', $clientId)->where('revoked_at')
            ->update(['revoked_at' => Time::now()->format('Y-m-d H:i:s')]);

        return $builder->db()->affectedRows() > 0;
    }

    /**
     * {@inheritDoc}
     */
    public function activeForUser(int $userId): array
    {
        $tables   = (array) setting('Auth.tables');
        $consents = (string) ($tables['oidc_consents'] ?? 'auth_oidc_consents');
        $clients  = (string) ($tables['oidc_clients'] ?? 'auth_oidc_clients');

        /** @var list<OidcConsent> $rows */
        $rows = $this->model
            ->select($consents . '.*, ' . $clients . '.client_id, ' . $clients . '.name AS client_name')
            ->join($clients, $clients . '.id = ' . $consents . '.oidc_client_id')
            ->where($consents . '.user_id', $userId)
            ->where($consents . '.revoked_at')
            ->where($clients . '.revoked_at')
            ->orderBy($consents . '.granted_at', 'DESC')
            ->findAll(500);

        return $rows;
    }

    /**
     * {@inheritDoc}
     */
    public function revokeForClient(int $clientId): int
    {
        $builder = $this->model->builder();
        $builder->where('oidc_client_id', $clientId)->where('revoked_at')
            ->update(['revoked_at' => Time::now()->format('Y-m-d H:i:s')]);

        return $builder->db()->affectedRows();
    }

    /**
     * {@inheritDoc}
     */
    public function deleteForUser(int $userId): void
    {
        $this->model->builder()->where('user_id', $userId)->delete();
    }
}
