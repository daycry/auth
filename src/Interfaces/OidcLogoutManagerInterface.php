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

use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\JoseException;

/**
 * OpenID Connect logout for the OAuth client (relying party), bound as
 * `service('oidcLogoutManager')`: session registration at login, back-channel
 * logout (OpenID Connect Back-Channel Logout 1.0) and RP-initiated logout
 * (OpenID Connect RP-Initiated Logout 1.0).
 */
interface OidcLogoutManagerInterface
{
    /**
     * Records the provider session of a completed OAuth login in the current
     * browser session (and, with `backchannelLogout`, in the database).
     *
     * @param string|null $sid     `sid` claim of a validated ID token.
     * @param string|null $idToken Raw ID token kept for `id_token_hint`.
     */
    public function registerLogin(User $user, string $provider, string $sub, ?string $sid, ?string $idToken): void;

    /**
     * False when the current browser session was ended by a back-channel logout.
     */
    public function isCurrentSessionActive(): bool;

    /**
     * Ends the current browser session's provider session locally (the user
     * signed out of this application).
     */
    public function forgetCurrentSession(): void;

    /**
     * Validates a logout token (§2.6) for a provider.
     *
     * @return array{sub: string|null, sid: string|null}
     *
     * @throws JoseException When the token must be rejected.
     */
    public function validateLogoutToken(string $provider, string $logoutToken): array;

    /**
     * Ends the local sessions a validated logout token designates.
     *
     * @return int Number of sessions terminated.
     */
    public function terminate(string $provider, ?string $sub, ?string $sid): int;

    /**
     * RP-initiated logout target for the current session, or null when the
     * session did not come from a provider with an `endSessionEndpoint`.
     *
     * @return array{url: string, state: string}|null
     */
    public function endSessionRedirect(): ?array;
}
