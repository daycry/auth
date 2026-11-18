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

use CodeIgniter\Events\Events;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\HmacToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Exceptions\SecurityException;
use Daycry\Auth\Interfaces\HmacTokenRepositoryInterface;
use Daycry\Auth\Services\AuditLogger;
use Throwable;

/**
 * HMAC-SHA256 request-signing keys, stored in the identities table:
 * `secret` = public key id, `secret2` = encrypted shared secret,
 * `extra` = JSON scopes, `revoked_at` = soft revocation.
 *
 * Events: `hmac-token-created` ($user, $token without the secret) and
 * `hmac-token-revoked` ($user, $token|null when all keys were revoked).
 */
class HmacTokenRepository implements HmacTokenRepositoryInterface
{
    /**
     * Prefix of every public key id.
     */
    public const KEY_ID_PREFIX = 'hk_';

    public function __construct(
        protected readonly UserIdentityModel $identityModel,
    ) {
    }

    /**
     * {@inheritDoc}
     */
    public function generateHmacToken(User $user, string $name, array $scopes = ['*']): HmacToken
    {
        if ($user->id === null) {
            throw new SecurityException('Cannot create an HMAC key for an unsaved user.');
        }

        $secret = bin2hex(random_bytes(32));
        $keyId  = self::KEY_ID_PREFIX . bin2hex(random_bytes(16));

        $this->identityModel->insert([
            'user_id' => $user->id,
            'type'    => IdentityType::HMAC_SHA256->value,
            'name'    => mb_substr($name, 0, 255),
            'secret'  => $keyId,
            'secret2' => $this->encrypt($secret),
            'extra'   => json_encode(array_values($scopes), JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
        ]);

        $token = $this->getHmacToken($user, $keyId);

        if (! $token instanceof HmacToken) {
            throw new SecurityException('The HMAC key could not be stored.');
        }

        service('auditLogger')->record(AuditLogger::EVENT_HMAC_KEY_CREATED, (int) $user->id, [
            'identity_id' => (int) $token->id,
            'key_id'      => $keyId,
            'token_name'  => $token->name,
        ]);

        // Listeners get the key without any secret material.
        $eventToken = clone $token;
        unset($eventToken->secret2);
        Events::trigger('hmac-token-created', $user, $eventToken);

        $token->raw_secret = $secret;

        return $token;
    }

    /**
     * {@inheritDoc}
     */
    public function findActiveByKeyId(string $keyId): ?HmacToken
    {
        if (! self::isWellFormedKeyId($keyId)) {
            return null;
        }

        $token = $this->identityModel
            ->where('type', IdentityType::HMAC_SHA256->value)
            ->where('secret', $keyId)
            ->where('revoked_at')
            ->asObject(HmacToken::class)
            ->first();

        if (! $token instanceof HmacToken) {
            return null;
        }

        // user() resolves through the provider, which honours soft deletes.
        return $token->user() instanceof User ? $token : null;
    }

    /**
     * {@inheritDoc}
     */
    public function decryptSecret(HmacToken $token): string
    {
        try {
            $raw = base64_decode((string) $token->secret2, true);

            if ($raw === false || $raw === '') {
                throw new SecurityException('Malformed HMAC secret.');
            }

            $secret = (string) service('encrypter')->decrypt($raw);
        } catch (Throwable $e) {
            throw new SecurityException('The HMAC secret cannot be decrypted: ' . $e->getMessage(), 0, $e);
        }

        if ($secret === '') {
            throw new SecurityException('Empty HMAC secret.');
        }

        return $secret;
    }

    /**
     * {@inheritDoc}
     */
    public function touch(HmacToken $token): void
    {
        $throttle = (int) (setting('AuthSecurity.tokenLastUsedThrottle') ?? 0);
        $last     = $token->last_used_at;

        if ($throttle > 0 && $last instanceof Time && $last->isAfter(Time::now()->subSeconds($throttle))) {
            return;
        }

        $now                 = Time::now()->format('Y-m-d H:i:s');
        $token->last_used_at = $now;

        $this->identityModel->builder()
            ->where('id', $token->id)
            ->update(['last_used_at' => $now]);
    }

    /**
     * {@inheritDoc}
     */
    public function getHmacTokens(User $user): array
    {
        /** @var list<HmacToken> */
        return $this->identityModel
            ->where('user_id', $user->id)
            ->where('type', IdentityType::HMAC_SHA256->value)
            ->where('revoked_at')
            ->orderBy($this->identityModel->primaryKey)
            ->asObject(HmacToken::class)
            ->findAll();
    }

    /**
     * {@inheritDoc}
     */
    public function getHmacToken(User $user, string $keyId): ?HmacToken
    {
        if (! self::isWellFormedKeyId($keyId)) {
            return null;
        }

        $token = $this->identityModel
            ->where('user_id', $user->id)
            ->where('type', IdentityType::HMAC_SHA256->value)
            ->where('secret', $keyId)
            ->where('revoked_at')
            ->asObject(HmacToken::class)
            ->first();

        return $token instanceof HmacToken ? $token : null;
    }

    /**
     * {@inheritDoc}
     */
    public function getHmacTokenById(int|string $id, User $user): ?HmacToken
    {
        $token = $this->identityModel
            ->where('user_id', $user->id)
            ->where('type', IdentityType::HMAC_SHA256->value)
            ->where('id', $id)
            ->where('revoked_at')
            ->asObject(HmacToken::class)
            ->first();

        return $token instanceof HmacToken ? $token : null;
    }

    /**
     * {@inheritDoc}
     */
    public function softRevokeHmacToken(User $user, string $keyId): void
    {
        $token = $this->getHmacToken($user, $keyId);

        if (! $token instanceof HmacToken) {
            return;
        }

        $this->identityModel->revokeIdentityById((int) $token->id);

        service('auditLogger')->record(AuditLogger::EVENT_HMAC_KEY_REVOKED, (int) $user->id, [
            'identity_id' => (int) $token->id,
            'key_id'      => $keyId,
            'token_name'  => $token->name,
        ]);

        unset($token->secret2);
        Events::trigger('hmac-token-revoked', $user, $token);
    }

    /**
     * {@inheritDoc}
     */
    public function softRevokeAllHmacTokens(User $user): void
    {
        $this->identityModel->revokeIdentitiesByUserAndType((int) $user->id, IdentityType::HMAC_SHA256->value);

        service('auditLogger')->record(AuditLogger::EVENT_HMAC_KEY_REVOKED, (int) $user->id, [
            'scope' => 'all_hmac_keys',
        ]);

        Events::trigger('hmac-token-revoked', $user, null);
    }

    /**
     * {@inheritDoc}
     */
    public function reencryptSecrets(): int
    {
        $count = 0;

        $tokens = $this->identityModel
            ->where('type', IdentityType::HMAC_SHA256->value)
            ->where('revoked_at')
            ->asObject(HmacToken::class)
            ->findAll();

        foreach ($tokens as $token) {
            $this->identityModel->builder()
                ->where('id', $token->id)
                ->update(['secret2' => $this->encrypt($this->decryptSecret($token))]);
            $count++;
        }

        return $count;
    }

    /**
     * Whether $keyId has the shape of a generated key id (cheap pre-filter
     * that keeps arbitrary header input away from the database).
     */
    public static function isWellFormedKeyId(string $keyId): bool
    {
        return preg_match('/\Ahk_[0-9a-f]{32}\z/', $keyId) === 1;
    }

    /**
     * Encrypts a shared secret for storage (base64 of the encrypter output).
     */
    protected function encrypt(string $secret): string
    {
        return base64_encode((string) service('encrypter')->encrypt($secret));
    }
}
