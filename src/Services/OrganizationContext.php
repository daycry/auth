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

namespace Daycry\Auth\Services;

use CodeIgniter\HTTP\IncomingRequest;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Throwable;

/**
 * The current organization of the request (`service('organizationContext')`).
 *
 * Resolution order: an organization set during this request, then the
 * configured header (`X-Organization: <uuid|slug>`) for API clients, then the
 * organization remembered in the session for the session authenticator.
 * Only an *active* membership of the authenticated user is ever accepted, and
 * it is re-checked on every request. A header naming an organization the user
 * does not belong to resolves to no organization: it never falls back to the
 * session value.
 */
class OrganizationContext
{
    protected ?Organization $organization         = null;
    protected ?OrganizationMembership $membership = null;
    protected bool $resolved                      = false;

    /**
     * Whether organizations are enabled.
     */
    public function enabled(): bool
    {
        return (bool) (setting('AuthOrganizations.enabled') ?? false);
    }

    /**
     * The current organization, or null.
     */
    public function current(): ?Organization
    {
        $this->resolve();

        return $this->organization;
    }

    /**
     * The authenticated user's active membership of the current organization.
     */
    public function membership(): ?OrganizationMembership
    {
        $this->resolve();

        return $this->membership;
    }

    /**
     * Makes $organization current for this request and, with $remember, for
     * the following requests of the session authenticator. Returns false,
     * changing nothing, when the authenticated user is not an active member.
     */
    public function set(int|Organization|string $organization, bool $remember = true): bool
    {
        $user = $this->user();
        if (! $user instanceof User) {
            return false;
        }

        $resolved = $this->resolveFor($user, $organization);
        if ($resolved === null) {
            return false;
        }

        [$this->organization, $this->membership] = $resolved;
        $this->resolved                          = true;

        if ($remember && $this->usesSession()) {
            session()->set($this->sessionKey(), $this->organization->id);
        }

        return true;
    }

    /**
     * Forgets the current organization (and the session value).
     */
    public function clear(): void
    {
        $this->organization = null;
        $this->membership   = null;
        $this->resolved     = true;

        if ($this->usesSession()) {
            session()->remove($this->sessionKey());
        }
    }

    /**
     * Drops the per-request cache, so the next call resolves again.
     */
    public function reset(): void
    {
        $this->organization = null;
        $this->membership   = null;
        $this->resolved     = false;
    }

    /**
     * The organization and the *active* membership of $user, or null.
     *
     * @return array{0: Organization, 1: OrganizationMembership}|null
     */
    public function resolveFor(User $user, int|Organization|string $organization): ?array
    {
        if (! $this->enabled() || $user->id === null) {
            return null;
        }

        $repository = $this->repository();
        if (! $organization instanceof Organization) {
            $organization = is_int($organization) ? $repository->findById($organization) : $repository->findByIdentifier($organization);
        }
        if (! $organization instanceof Organization) {
            return null;
        }

        $membership = $repository->membership($organization->id, (int) $user->id);

        return $membership instanceof OrganizationMembership && $membership->isActive() ? [$organization, $membership] : null;
    }

    /**
     * The organization identifier sent by an API client, if any.
     */
    public function requestedIdentifier(): ?string
    {
        $request = service('request');
        if (! $request instanceof IncomingRequest) {
            return null;
        }

        $value = trim($request->getHeaderLine((string) (setting('AuthOrganizations.contextHeader') ?? 'X-Organization')));

        return $value === '' ? null : $value;
    }

    protected function resolve(): void
    {
        if ($this->resolved) {
            return;
        }
        $this->resolved = true;

        $user = $this->user();
        if (! $user instanceof User || ! $this->enabled()) {
            return;
        }

        $resolved  = null;
        $requested = $this->requestedIdentifier();
        if ($requested !== null) {
            $resolved = $this->resolveFor($user, $requested);
        } elseif ($this->usesSession()) {
            $stored = session($this->sessionKey());
            if (is_numeric($stored)) {
                $resolved = $this->resolveFor($user, (int) $stored);
                if ($resolved === null) {
                    session()->remove($this->sessionKey());
                }
            }
        }

        if ($resolved !== null) {
            [$this->organization, $this->membership] = $resolved;
        }
    }

    protected function user(): ?User
    {
        try {
            return auth()->user();
        } catch (Throwable) {
            return null;
        }
    }

    protected function usesSession(): bool
    {
        try {
            return auth()->getAuthenticator() instanceof Session;
        } catch (Throwable) {
            return false;
        }
    }

    protected function sessionKey(): string
    {
        return (string) (setting('AuthOrganizations.contextSessionKey') ?? 'auth_organization');
    }

    protected function repository(): OrganizationRepositoryInterface
    {
        return service('organizationRepository');
    }
}
