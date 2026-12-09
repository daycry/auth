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

namespace Daycry\Auth\Services\Configuration;

use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Services\MfaPolicy;

final class ConfigurationAccess
{
    public const VIEW                = 'view';
    public const EDIT                = 'edit';
    public const PUBLISH             = 'publish';
    public const APPROVE             = 'approve';
    public const OIDC_VIEW           = 'oidc.view';
    public const ORGANIZATION_VIEW   = 'organization.view';
    public const SCIM_MANAGE         = 'scim.manage';
    public const OIDC_MANAGE         = 'oidc.manage';
    public const SSO_MANAGE          = 'sso.manage';
    public const INTEGRATION_APPROVE = 'integration.approve';

    public function __construct(private readonly AuthAdmin $policy)
    {
    }

    public function isOperator(User $user): bool
    {
        return $this->policy->enabled && isset($this->policy->operators[(string) $user->uuid]);
    }

    public function allows(string $operator, string $capability): bool
    {
        return $this->policy->enabled
            && preg_match('/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/i', $operator) === 1
            && in_array($capability, $this->policy->operators[$operator] ?? [], true);
    }

    public function authorize(string $operator, string $capability): void
    {
        if (! $this->allows($operator, $capability)) {
            throw new ConfigurationException('This operation is not allowed.', 403);
        }
    }

    public function hasCurrentApproval(?string $approver, ?int $approvedAt, string $capability = self::APPROVE): bool
    {
        $now = time();

        return $approver !== null && $approvedAt !== null && $approvedAt <= $now
            && $now - $approvedAt < max(1, min(3600, $this->policy->approvalLifetime))
            && $this->allows($approver, $capability);
    }

    /**
     * @return list<string>
     */
    public function organizationScopes(string $operator): array
    {
        return $this->allows($operator, self::ORGANIZATION_VIEW)
            ? $this->policy->organizationScopes[$operator] ?? []
            : [];
    }

    public function currentOperator(?string $capability): string
    {
        $authenticator = auth('session')->getAuthenticator();
        $user          = $authenticator->getUser();
        if (! $authenticator instanceof Session || ! $user instanceof User) {
            throw new ConfigurationException('An interactive administrator session is required.', 401);
        }

        $operator = (string) $user->uuid;
        if ($capability !== null) {
            $this->authorize($operator, $capability);
        } elseif (! $this->isOperator($user)) {
            throw new ConfigurationException('This operation is not allowed.', 403);
        }

        $now         = time();
        $interactive = (int) session(Session::AUTHENTICATED_AT_KEY);
        $confirmed   = (int) session('password_confirmed_at');
        $factorAt    = (int) session(MfaPolicy::PROOF_AT_KEY);
        $maxAge      = max(1, min(900, $this->policy->proofLifetime));

        if (
            $user->isBanned() || $authenticator->isImpersonating()
                              || $interactive <= 0 || $interactive > $now
                              || (string) session('auth_step_up_user') !== (string) $user->id
                              || (string) session(MfaPolicy::PROOF_USER_KEY) !== (string) $user->id
                              || ! in_array(session('auth_step_up_factor'), ['totp', 'passkey'], true)
                              || $confirmed < $interactive || $confirmed > $now || $now - $confirmed > $maxAge
                              || $factorAt < $confirmed || $factorAt > $now
        ) {
            throw new ConfigurationException('Confirm your identity with a passkey or TOTP to manage configuration.', 403);
        }

        return $operator;
    }
}
