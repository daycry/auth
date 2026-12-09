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
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\SsoException;

/**
 * Enterprise SSO orchestration (`service('ssoManager')`): discovery,
 * SP-initiated SAML 2.0 / OIDC sign-in, account linking, just-in-time
 * provisioning and password-login enforcement.
 */
interface SsoManagerInterface
{
    /**
     * Whether organizations and SSO are both enabled.
     */
    public function enabled(): bool;

    /**
     * The enabled connection owning the address's domain, or null.
     */
    public function connectionForEmail(string $email): ?SsoConnection;

    /**
     * The enabled, enforcing connection of the address's domain, or null.
     * Password (and magic-link) sign-in is refused for such addresses.
     */
    public function enforcedConnectionFor(?string $email): ?SsoConnection;

    /**
     * Whether the account must sign in through SSO.
     */
    public function requiresSso(User $user): bool;

    /**
     * Starts an SP-initiated sign-in; returns the IdP URL to redirect to.
     *
     * @param string|null $returnTo Local path to land on afterwards.
     *
     * @throws SsoException
     */
    public function begin(SsoConnection $connection, ?string $loginHint = null, ?string $returnTo = null): string;

    /**
     * Completes an OIDC callback and signs the user in.
     *
     * @param array<string, mixed> $query Callback query parameters.
     *
     * @return array{user: User, redirect: string|null}
     *
     * @throws SsoException
     */
    public function completeOidc(SsoConnection $connection, array $query): array;

    /**
     * Completes a SAML ACS POST (`$_POST['SAMLResponse']`) and signs the user in.
     *
     * @return array{user: User, redirect: string|null}
     *
     * @throws SsoException
     */
    public function completeSaml(SsoConnection $connection, ?string $relayState): array;

    /**
     * SAML SP metadata XML.
     *
     * @throws SsoException
     */
    public function metadata(SsoConnection $connection): string;
}
