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

use CodeIgniter\I18n\Time;

/**
 * RP-side OpenID Connect sessions used by back-channel logout.
 *
 * Rows are looked up by `session_key` (SHA-256 of the key kept in the
 * browser session) and terminated by `(provider, sid)` or `(provider, sub)`.
 */
class OidcSessionModel extends BaseModel
{
    protected $primaryKey     = 'id';
    protected $returnType     = 'array';
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'user_id',
        'provider',
        'sub',
        'sid',
        'session_key',
        'device_session_uuid',
        'created_at',
        'logged_out_at',
    ];
    protected $useTimestamps = false;

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['oidc_sessions'] ?? 'auth_oidc_sessions';
    }

    /**
     * The row of a browser session key (raw key, hashed here).
     *
     * @return array<string, mixed>|null
     */
    public function findByKey(string $rawKey): ?array
    {
        $row = $this->where('session_key', hash('sha256', $rawKey))->first();

        return is_array($row) ? $row : null;
    }

    /**
     * Active rows matching a logout token. A `sid` narrows to that session;
     * without it every session of the subject at the provider matches.
     *
     * @return list<array<string, mixed>>
     */
    public function findActive(string $provider, ?string $sub, ?string $sid): array
    {
        $builder = $this->where('provider', $provider)->where('logged_out_at');

        if ($sid !== null) {
            $builder = $builder->where('sid', $sid);
        }
        if ($sub !== null) {
            $builder = $builder->where('sub', $sub);
        }

        return $builder->findAll();
    }

    /**
     * Marks the given rows as logged out.
     *
     * @param list<int> $ids
     */
    public function terminate(array $ids): void
    {
        if ($ids === []) {
            return;
        }

        $this->builder()->whereIn('id', $ids)->where('logged_out_at')
            ->update(['logged_out_at' => Time::now()->format('Y-m-d H:i:s')]);
    }
}
