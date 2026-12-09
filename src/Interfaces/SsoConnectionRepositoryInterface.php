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

use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\SsoException;

/**
 * Enterprise SSO connections (`service('ssoConnectionRepository')`).
 *
 * Implementations store the protocol configuration encrypted, keep every
 * e-mail domain unique across connections and record consumed assertion /
 * ID-token identifiers so they can be used once only.
 */
interface SsoConnectionRepositoryInterface
{
    /**
     * @param list<string>         $domains
     * @param array<string, mixed> $config  Protocol settings (validated and encrypted).
     * @param array<string, mixed> $options `enabled`, `jit_provisioning`, `enforce`, `default_role`.
     *
     * @throws SsoException On invalid settings or a domain owned by another connection.
     */
    public function create(int $organizationId, string $protocol, string $name, array $domains, array $config, array $options = []): SsoConnection;

    /**
     * @param array<string, mixed> $changes Any of `name`, `domains`, `config`, `enabled`,
     *                                      `jit_provisioning`, `enforce`, `default_role`.
     *
     * @throws SsoException
     */
    public function update(SsoConnection $connection, array $changes): SsoConnection;

    public function delete(SsoConnection $connection): void;

    public function findByUuid(string $uuid): ?SsoConnection;

    /**
     * The connection owning an e-mail domain (enabled or not).
     */
    public function findByDomain(string $domain): ?SsoConnection;

    /**
     * @return list<SsoConnection>
     */
    public function forOrganization(int $organizationId): array;

    /**
     * Decrypted protocol settings.
     *
     * @return array<string, mixed>
     *
     * @throws SsoException When the stored settings cannot be decrypted.
     */
    public function config(SsoConnection $connection): array;

    /**
     * Records a one-time identifier (assertion id, ID token). Returns false
     * when it was already consumed (replay).
     */
    public function consume(SsoConnection $connection, string $identifier, int $expiresAt): bool;

    /**
     * Deletes expired replay records. Returns the number removed.
     */
    public function purgeReplayCache(): int;
}
