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

namespace Daycry\Auth\Filters;

use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RedirectResponse;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Services\OrganizationContext;

/**
 * Organization filter: `organization`, `organization:members.manage`,
 * `organization:segment=2,members.invite`.
 *
 * The organization comes from URI segment N when a `segment=N` argument is
 * given, otherwise from `service('organizationContext')` (the `X-Organization`
 * header or the session). The remaining arguments are organization-scoped
 * permissions; any one of them is enough.
 *
 * Responses: 404 when organizations are disabled, when no organization
 * resolves, or when the user is not an active member (no existence leak);
 * 403 when the member's role grants none of the permissions. Unauthenticated
 * requests are handled like the other authorization filters.
 */
class OrganizationFilter extends AbstractAuthFilter
{
    /**
     * @param array|null $arguments
     *
     * @return ResponseInterface|null
     */
    public function before(RequestInterface $request, $arguments = null)
    {
        $context = $this->context();
        if (! $context->enabled()) {
            return $this->notFound($request);
        }

        if (! auth()->loggedIn()) {
            return $this->handleUnauthenticated();
        }

        if (auth()->getAuthenticator() instanceof Session) {
            $mfaResponse = (new MfaRequiredFilter())->before($request);
            if ($mfaResponse !== null) {
                return $mfaResponse;
            }
        }

        [$segment, $permissions] = $this->parseArguments((array) ($arguments ?? []));

        if ($segment !== null) {
            $identifier = $request instanceof IncomingRequest ? $this->segmentValue($request, $segment) : '';
            if ($identifier === '' || ! $context->set($identifier, false)) {
                return $this->notFound($request);
            }
        }

        $membership = $context->membership();
        if (! $membership instanceof OrganizationMembership) {
            return $this->notFound($request);
        }

        if ($permissions !== [] && ! (new OrganizationRoles())->allows($membership->role, ...$permissions)) {
            return $this->redirectToDeniedUrl($request);
        }

        return null;
    }

    /**
     * Not used: {@see before()} performs the membership and role checks.
     */
    protected function isAuthorized(array $arguments): bool
    {
        $membership = $this->context()->membership();

        return $membership instanceof OrganizationMembership
            && ($arguments === [] || (new OrganizationRoles())->allows($membership->role, ...$arguments));
    }

    /**
     * 403 for members whose role lacks the permission.
     */
    protected function redirectToDeniedUrl(RequestInterface $request): RedirectResponse|ResponseInterface
    {
        $response = service('response')->setStatusCode(403);

        return $this->expectsJson($request)
            ? $response->setJSON(['status' => 'error', 'error' => 'forbidden', 'message' => lang('AuthOrganizations.forbidden')])
            : $response->setBody(lang('AuthOrganizations.forbidden'));
    }

    /**
     * Same response whether the organization does not exist or the user is
     * not a member of it.
     */
    protected function notFound(RequestInterface $request): ResponseInterface
    {
        $response = service('response')->setStatusCode(404);

        return $this->expectsJson($request)
            ? $response->setJSON(['status' => 'error', 'error' => 'not_found', 'message' => lang('AuthOrganizations.notFound')])
            : $response->setBody(lang('AuthOrganizations.notFound'));
    }

    protected function context(): OrganizationContext
    {
        return service('organizationContext');
    }

    /**
     * Splits `segment=N` from the permission arguments.
     *
     * @param list<mixed> $arguments
     *
     * @return array{0: int|null, 1: list<string>}
     */
    protected function parseArguments(array $arguments): array
    {
        $segment     = null;
        $permissions = [];

        foreach ($arguments as $argument) {
            $argument = trim((string) $argument);
            if (preg_match('/^segment=(\d{1,2})$/', $argument, $match) === 1) {
                $segment = (int) $match[1];
            } elseif ($argument !== '') {
                $permissions[] = $argument;
            }
        }

        return [$segment, $permissions];
    }

    protected function segmentValue(IncomingRequest $request, int $segment): string
    {
        $segments = $request->getUri()->getSegments();

        return isset($segments[$segment - 1]) ? urldecode((string) $segments[$segment - 1]) : '';
    }
}
