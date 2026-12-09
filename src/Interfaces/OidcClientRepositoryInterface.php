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

namespace Daycry\Auth\Interfaces;

use Daycry\Auth\Entities\OidcClient;
use InvalidArgumentException;

/**
 * Storage of OpenID Connect clients (`service('oidcClientRepository')`).
 */
interface OidcClientRepositoryInterface
{
    /**
     * Finds a client by its public identifier, revoked ones included.
     */
    public function findByClientId(string $clientId): ?OidcClient;

    /**
     * Finds a client by its primary key, revoked ones included.
     */
    public function findById(int $id): ?OidcClient;

    /**
     * Registers a client. Confidential clients receive a secret that is
     * returned here once and stored only as a SHA-256 hash.
     *
     * @param list<string> $redirectUris           Exact-match redirect URIs (at least one).
     * @param list<string> $postLogoutRedirectUris Exact-match RP-initiated logout targets.
     * @param list<string> $scopes                 Scopes the client may request.
     *
     * @return array{client: OidcClient, secret: string|null}
     *
     * @throws InvalidArgumentException When an argument is invalid.
     */
    public function create(
        string $name,
        array $redirectUris,
        array $postLogoutRedirectUris = [],
        array $scopes = ['openid'],
        string $authMethod = OidcClient::AUTH_BASIC,
        bool $firstParty = false,
    ): array;

    /**
     * @return list<OidcClient>
     */
    public function all(): array;

    /**
     * Revokes a client. Returns false when it does not exist or was revoked.
     */
    public function revoke(string $clientId): bool;

    /**
     * Replaces the secret of an active confidential client and returns the
     * new raw secret (shown once), or null when that is not possible.
     */
    public function rotateSecret(string $clientId): ?string;

    /**
     * Constant-time check of a presented client secret.
     */
    public function verifySecret(OidcClient $client, string $secret): bool;
}
