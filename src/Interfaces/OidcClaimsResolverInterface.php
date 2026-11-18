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
use Daycry\Auth\Entities\User;

/**
 * Resolves the user claims released for granted scopes
 * (`service('oidcClaimsResolver')`). Replace it to add custom claims.
 */
interface OidcClaimsResolverInterface
{
    /**
     * Claims for the granted scopes, keyed by claim name. Never returns the
     * protocol claims (`sub`, `iss`, `aud`, ...); null values are dropped.
     *
     * @param list<string> $scopes Scopes granted to this client.
     *
     * @return array<string, mixed>
     */
    public function resolve(User $user, array $scopes, OidcClient $client): array;

    /**
     * Every claim name this resolver may return (published in discovery).
     *
     * @return list<string>
     */
    public function supportedClaims(): array;
}
