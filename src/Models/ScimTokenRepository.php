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
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Exceptions\OrganizationException;
use Daycry\Auth\Interfaces\ScimTokenRepositoryInterface;

/**
 * Default SCIM token storage.
 */
class ScimTokenRepository implements ScimTokenRepositoryInterface
{
    public const PREFIX         = 'scim_';
    public const AUDIT_ISSUED   = 'scim.token_issued';
    public const AUDIT_REVOKED  = 'scim.token_revoked';
    private const TOUCH_SECONDS = 60;

    protected function tokens(): ScimTokenModel
    {
        /** @var ScimTokenModel */
        return model(ScimTokenModel::class);
    }

    protected function organizations(): OrganizationModel
    {
        /** @var OrganizationModel */
        return model(OrganizationModel::class);
    }

    public function issue(int $organizationId, ?string $name = null, ?int $lifetime = null): array
    {
        $organization = $this->organizations()->find($organizationId);
        if (! $organization instanceof Organization) {
            throw OrganizationException::notMember();
        }

        $raw = self::PREFIX . bin2hex(random_bytes(32));
        $id  = $this->tokens()->insert([
            'organization_id' => $organizationId,
            'name'            => $name === null ? null : mb_substr(trim($name), 0, 255),
            'token'           => hash('sha256', $raw),
            'expires_at'      => $lifetime !== null && $lifetime > 0 ? Time::now()->addSeconds($lifetime)->toDateTimeString() : null,
        ]);

        if ($id === false) {
            throw new DatabaseException('The SCIM token could not be stored.');
        }
        $token = $this->tokens()->find($id);
        if (! $token instanceof ScimToken) {
            throw new DatabaseException('The SCIM token could not be stored.');
        }
        service('auditLogger')->record(self::AUDIT_ISSUED, null, ['organization' => $organization->uuid, 'token' => $token->uuid]);

        return ['token' => $token, 'raw' => $raw];
    }

    public function findUsable(string $raw): ?ScimToken
    {
        if (preg_match('/^' . self::PREFIX . '[0-9a-f]{64}$/', $raw) !== 1) {
            return null;
        }

        $hash = hash('sha256', $raw);

        /** @var ScimToken|null $token */
        $token = $this->tokens()->where('token', $hash)->first();

        if (! $token instanceof ScimToken || ! hash_equals((string) $token->token, $hash) || ! $token->isUsable()) {
            return null;
        }

        return $this->organizations()->find($token->organization_id) instanceof Organization ? $token : null;
    }

    public function forOrganization(int $organizationId): array
    {
        /** @var list<ScimToken> */
        return $this->tokens()->where('organization_id', $organizationId)->orderBy('id', 'ASC')->findAll(1000);
    }

    public function revoke(int $organizationId, string $uuid): bool
    {
        $token = $this->findUnrevoked($organizationId, $uuid);

        if (! $token instanceof ScimToken) {
            return false;
        }

        $model   = $this->tokens();
        $updated = $model->where('organization_id', $organizationId)->where('revoked_at')
            ->update($token->id, ['revoked_at' => Time::now()->toDateTimeString()]);
        if (! $updated || $model->builder()->db()->affectedRows() !== 1) {
            return false;
        }

        /** @var Organization|null $organization */
        $organization = $this->organizations()->find($organizationId);
        service('auditLogger')->record(self::AUDIT_REVOKED, null, ['organization' => $organization?->uuid, 'token' => $token->uuid]);

        return true;
    }

    public function findUnrevoked(int $organizationId, string $uuid): ?ScimToken
    {
        $token = $this->tokens()->where('organization_id', $organizationId)
            ->where('uuid', strtolower($uuid))->where('revoked_at')->first();

        return $token instanceof ScimToken ? $token : null;
    }

    public function usesConnection(BaseConnection $db): bool
    {
        return $this->tokens()->builder()->db() === $db && $this->organizations()->builder()->db() === $db;
    }

    public function touch(ScimToken $token): void
    {
        if ($token->last_used_at instanceof Time && $token->last_used_at->getTimestamp() > time() - self::TOUCH_SECONDS) {
            return;
        }

        $this->tokens()->builder()->where('id', $token->id)->update(['last_used_at' => Time::now()->toDateTimeString()]);
    }
}
