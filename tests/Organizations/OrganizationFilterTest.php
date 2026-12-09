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

namespace Tests\Organizations;

use CodeIgniter\Test\FeatureTestTrait;
use Config\Services;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;
use Tests\Support\Organizations\OrganizationFixtures;

/**
 * The `organization` filter and the request organization context.
 *
 * @internal
 */
final class OrganizationFilterTest extends DatabaseTestCase
{
    use FeatureTestTrait;
    use OrganizationFixtures;

    private User $owner;
    private User $member;
    private Organization $org;
    private Organization $foreign;

    protected function setUp(): void
    {
        $_SESSION = [];
        parent::setUp();
        $this->enableOrganizations();

        $routes = service('routes');
        $routes->get('login', static fn (): string => 'login', ['as' => 'login']);
        $routes->get('org-area', static fn (): string => 'org:' . service('organizationContext')->current()?->slug, ['filter' => 'organization']);
        $routes->get('org-invite', static fn (): string => 'invite', ['filter' => 'organization:members.invite']);
        $routes->get('tenants/(:segment)/billing', static fn (): string => 'billing:' . service('organizationContext')->current()?->slug, ['filter' => 'organization:segment=2,organization.view']);
        Services::injectMock('routes', $routes);

        $this->owner   = $this->userWithEmail('owner@example.com');
        $this->member  = $this->userWithEmail('member@example.com');
        $this->org     = $this->organizationOwnedBy($this->owner);
        $this->foreign = $this->organizationOwnedBy($this->userWithEmail('foreign@example.com'), 'Foreign');
        $this->orgRepository()->addMember($this->org->id, (int) $this->member->id, 'member');
    }

    private function as(User $user, array $session = [], array $headers = []): self
    {
        Services::resetSingle('auth');
        Services::resetSingle('organizationContext');

        return $this->withSession(['user' => ['id' => $user->id]] + $session)->withHeaders($headers);
    }

    public function testDisabledFeatureAnswers404(): void
    {
        setting('AuthOrganizations.enabled', false);

        $this->as($this->owner, [], ['X-Organization' => $this->org->slug])->get('org-area')->assertStatus(404);
    }

    public function testUnauthenticatedRequestsAreSentToLogin(): void
    {
        $this->withHeaders(['X-Organization' => $this->org->slug])->get('org-area')->assertRedirectTo('/login');
    }

    public function testNoOrganizationResolves404(): void
    {
        $this->as($this->owner)->get('org-area')->assertStatus(404);
    }

    public function testHeaderSelectsTheOrganizationForMembersOnly(): void
    {
        $result = $this->as($this->member, [], ['X-Organization' => $this->org->uuid])->get('org-area');
        $result->assertStatus(200);
        $result->assertSee('org:acme-inc');

        $this->as($this->member, [], ['X-Organization' => $this->foreign->slug])->get('org-area')->assertStatus(404);
        $this->as($this->member, [], ['X-Organization' => 'nope'])->get('org-area')->assertStatus(404);
    }

    public function testAForeignHeaderNeverFallsBackToTheSessionOrganization(): void
    {
        $this->as($this->member, ['auth_organization' => $this->org->id], ['X-Organization' => $this->foreign->slug])
            ->get('org-area')
            ->assertStatus(404);
    }

    public function testSessionOrganizationIsRecheckedOnEveryRequest(): void
    {
        $this->as($this->member, ['auth_organization' => $this->org->id])->get('org-area')->assertSee('org:acme-inc');
        $this->as($this->member, ['auth_organization' => $this->foreign->id])->get('org-area')->assertStatus(404);

        $this->orgRepository()->setStatus($this->org->id, (int) $this->member->id, 'suspended');
        $this->as($this->member, ['auth_organization' => $this->org->id])->get('org-area')->assertStatus(404);
    }

    public function testPermissionArgumentGives403ToMembersAnd200ToAllowedRoles(): void
    {
        $headers = ['X-Organization' => $this->org->slug];

        $this->as($this->member, [], $headers)->get('org-invite')->assertStatus(403);
        $this->as($this->member, [], $headers + ['Accept' => 'application/json'])->get('org-invite')->assertJSONFragment(['error' => 'forbidden']);
        $this->as($this->owner, [], $headers)->get('org-invite')->assertSee('invite');
    }

    public function testSegmentArgumentReadsTheOrganizationFromTheUri(): void
    {
        $this->as($this->member)->get('tenants/acme-inc/billing')->assertSee('billing:acme-inc');
        $this->as($this->member)->get('tenants/foreign/billing')->assertStatus(404);
        $this->as($this->member)->get('tenants/unknown/billing')->assertStatus(404);
        $this->assertArrayNotHasKey('auth_organization', $_SESSION, 'A URI segment does not change the remembered organization.');
    }

    public function testUserHelpersAndTheDisabledFeature(): void
    {
        $this->assertSame('member', $this->member->organizationRole($this->org->slug));
        $this->assertTrue($this->member->canInOrganization($this->org->id, 'members.view'));
        $this->assertFalse($this->member->canInOrganization($this->org->id, 'members.invite'));
        $this->assertFalse($this->member->canInOrganization($this->org->id));
        $this->assertTrue($this->owner->canInOrganization($this->org, 'anything.custom'));
        $this->assertSame(['acme-inc'], array_map(static fn ($o) => $o->slug, $this->member->organizations()));

        setting('AuthOrganizations.enabled', false);
        $fresh = model(UserModel::class)->findById($this->member->id);
        $this->assertInstanceOf(User::class, $fresh);
        $this->assertSame([], $fresh->organizations());
        $this->assertNull($fresh->organizationRole($this->org->slug));
        $this->assertFalse($fresh->belongsToOrganization($this->org));
        $this->assertFalse(service('organizationContext')->set($this->org));
    }
}
