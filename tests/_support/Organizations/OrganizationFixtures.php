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

namespace Tests\Support\Organizations;

use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;

/**
 * Shared fixtures for the organization, SSO and SCIM tests.
 */
trait OrganizationFixtures
{
    protected function enableOrganizations(array $settings = []): void
    {
        setting('AuthOrganizations.enabled', true);

        foreach ($settings as $key => $value) {
            setting('AuthOrganizations.' . $key, $value);
        }
    }

    protected function orgRepository(): OrganizationRepositoryInterface
    {
        return service('organizationRepository');
    }

    protected function userWithEmail(string $email, string $password = 'Correct-Horse-Battery-9'): User
    {
        $user = fake(UserModel::class, ['username' => str_replace(['@', '.'], '_', $email)]);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => $email, 'password' => $password]);

        return model(UserModel::class)->findById($user->id);
    }

    protected function organizationOwnedBy(User $owner, string $name = 'Acme Inc'): Organization
    {
        return $this->orgRepository()->create(['name' => $name], $owner);
    }
}
