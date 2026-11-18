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

use Daycry\Auth\Exceptions\JoseException;

/**
 * Supplies the public signing keys published at a JWKS URI.
 *
 * Bound as `service('jwksProvider')`; replace it to add custom caching, pinning
 * or an offline key store.
 */
interface JwksProviderInterface
{
    /**
     * Returns the public signature keys of the set.
     *
     * @param bool $forceRefresh Bypass the cache (throttled by the implementation).
     *
     * @return list<array<string, mixed>>
     *
     * @throws JoseException When the set cannot be fetched or parsed.
     */
    public function getKeys(string $jwksUri, bool $forceRefresh = false): array;
}
