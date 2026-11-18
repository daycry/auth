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

namespace Tests\Controllers;

use CodeIgniter\Router\RouteCollection;
use CodeIgniter\Test\FeatureTestTrait;
use CodeIgniter\Test\TestResponse;
use Config\Services;
use Daycry\Auth\Auth as AuthService;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\User;
use Tests\Support\CapturingEmail;
use Tests\Support\DatabaseTestCase;
use Tests\Support\ListensToEvents;
use Tests\Support\Organizations\OrganizationFixtures;

/**
 * @internal
 */
final class OrganizationControllerTest extends DatabaseTestCase
{
    use FeatureTestTrait;
    use ListensToEvents;
    use OrganizationFixtures;

    protected $namespace;

    protected function setUp(): void
    {
        parent::setUp();
        $this->enableOrganizations();
        $this->registerRoutes();
        CapturingEmail::install();
    }

    protected function tearDown(): void
    {
        $this->stopListening();
        parent::tearDown();
    }

    private function registerRoutes(): RouteCollection
    {
        $routes = service('routes');
        (new AuthService(config('Auth')))->routes($routes, ['routeFilters' => false]);
        Services::injectMock('routes', $routes);

        return $routes;
    }

    /**
     * A JSON request signed in as $user.
     */
    private function as(User $user): self
    {
        Services::resetSingle('auth');
        Services::resetSingle('organizationContext');

        return $this->withSession(['user' => ['id' => $user->id]])->withHeaders(['Accept' => 'application/json']);
    }

    private function postJson(User $user, string $uri, array $body = []): TestResponse
    {
        if ($body === []) {
            return $this->as($user)->post($uri);
        }

        return $this->as($user)->withBodyFormat('json')->post($uri, $body);
    }

    /**
     * Asserts the status and returns the decoded JSON body.
     */
    private function payload(TestResponse $result, int $status = 200): array
    {
        $result->assertStatus($status);

        return json_decode((string) $result->getJSON(), true);
    }

    /**
     * @return array{0: User, 1: Organization}
     */
    private function ownerAndOrg(): array
    {
        $owner = $this->userWithEmail('owner@example.com');

        return [$owner, $this->organizationOwnedBy($owner)];
    }

    public function testRoutesAreNotRegisteredWhileDisabled(): void
    {
        setting('AuthOrganizations.enabled', false);
        $routes = new RouteCollection(service('locator'), config('Modules'), config('Routing'));
        (new AuthService(config('Auth')))->routes($routes);

        $this->assertArrayNotHasKey('organizations', $routes->getRoutes('GET'));
        $this->assertArrayHasKey('login', $routes->getRoutes('GET'));

        setting('AuthOrganizations.enabled', true);
        $routes = new RouteCollection(service('locator'), config('Modules'), config('Routing'));
        (new AuthService(config('Auth')))->routes($routes);
        $this->assertArrayHasKey('organizations', $routes->getRoutes('GET'));
    }

    public function testEveryActionAnswers404WhenDisabledEvenIfRoutesExist(): void
    {
        [$owner, $org] = $this->ownerAndOrg();
        setting('AuthOrganizations.enabled', false);

        $this->as($owner)->get('organizations')->assertStatus(404);
        $this->as($owner)->get('organizations/' . $org->slug)->assertStatus(404);
        $this->postJson($owner, 'organizations/' . $org->slug . '/invitations', ['email' => 'x@example.com'])->assertStatus(404);
    }

    public function testRequiresAuthentication(): void
    {
        $result = $this->withHeaders(['Accept' => 'application/json'])->get('organizations');

        $result->assertStatus(401);
    }

    public function testIndexListsOnlyActiveMemberships(): void
    {
        [$owner, $org] = $this->ownerAndOrg();
        $other         = $this->organizationOwnedBy($this->userWithEmail('stranger@example.com'), 'Other');
        $suspended     = $this->orgRepository()->create(['name' => 'Suspended']);
        $this->orgRepository()->addMember($suspended->id, (int) $owner->id, 'member', ['status' => 'suspended']);

        $payload = $this->payload($this->as($owner)->get('organizations'), 200);

        $this->assertSame([$org->uuid], array_column($payload['organizations'], 'id'));
        $this->assertSame('owner', $payload['organizations'][0]['role']);
        $this->assertNotContains($other->uuid, array_column($payload['organizations'], 'id'));
    }

    public function testNonMembersGetTheSame404AsUnknownOrganizations(): void
    {
        [, $org]  = $this->ownerAndOrg();
        $stranger = $this->userWithEmail('stranger@example.com');

        $unknown  = $this->as($stranger)->get('organizations/does-not-exist');
        $existing = $this->as($stranger)->get('organizations/' . $org->slug);

        $unknown->assertStatus(404);
        $existing->assertStatus(404);
        $this->assertSame($this->payload($unknown, 404)['error'], $this->payload($existing, 404)['error']);
        $this->assertSame($this->payload($unknown, 404)['message'], $this->payload($existing, 404)['message']);
        $this->as($stranger)->get('organizations/' . $org->uuid . '/members')->assertStatus(404);
    }

    public function testSuspendedMembersAreTreatedAsNonMembers(): void
    {
        [, $org] = $this->ownerAndOrg();
        $member  = $this->userWithEmail('member@example.com');
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'admin', ['status' => 'suspended']);

        $this->as($member)->get('organizations/' . $org->slug)->assertStatus(404);
    }

    public function testMembersWithoutPermissionGet403(): void
    {
        [, $org] = $this->ownerAndOrg();
        $member  = $this->userWithEmail('member@example.com');
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'member');

        $this->as($member)->get('organizations/' . $org->slug)->assertStatus(200);
        $this->as($member)->get('organizations/' . $org->slug . '/members')->assertStatus(200);
        $this->postJson($member, 'organizations/' . $org->slug, ['name' => 'Hijacked'])->assertStatus(403);
        $this->postJson($member, 'organizations/' . $org->slug . '/invitations', ['email' => 'x@example.com'])->assertStatus(403);
        $this->as($member)->get('organizations/' . $org->slug . '/invitations')->assertStatus(403);
        $this->postJson($member, 'organizations/' . $org->slug . '/delete')->assertStatus(403);
        $this->assertSame('Acme Inc', $this->orgRepository()->findById($org->id)?->name);
    }

    public function testCreateIsOffByDefaultAndBoundedPerUser(): void
    {
        $user = $this->userWithEmail('creator@example.com');
        $this->postJson($user, 'organizations', ['name' => 'Mine'])->assertStatus(403);

        $this->enableOrganizations(['allowUserCreateOrganizations' => true, 'maxOrganizationsPerUser' => 1]);
        $result  = $this->postJson($user, 'organizations', ['name' => 'Mine', 'slug' => 'mine']);
        $payload = $this->payload($result, 201);
        $this->assertSame('mine', $payload['organization']['slug']);
        $this->assertSame('owner', $payload['organization']['role']);

        $this->postJson($user, 'organizations', ['name' => 'Second'])->assertStatus(403);
        $this->postJson($this->userWithEmail('b@example.com'), 'organizations', ['name' => 'Dup', 'slug' => 'mine'])->assertStatus(409);
        $this->postJson($this->userWithEmail('c@example.com'), 'organizations', ['name' => ''])->assertStatus(422);
    }

    public function testUpdateAndSettings(): void
    {
        [$owner, $org] = $this->ownerAndOrg();

        $payload = $this->payload($this->postJson($owner, 'organizations/' . $org->uuid, ['name' => 'Acme Corp', 'settings' => ['theme' => 'dark']]), 200);

        $this->assertSame('Acme Corp', $payload['organization']['name']);
        $this->assertSame(['theme' => 'dark'], $payload['organization']['settings']);
        $this->postJson($owner, 'organizations/' . $org->uuid, ['settings' => 'scalar'])->assertStatus(422);
    }

    public function testInvalidJsonBodyIsRejected(): void
    {
        [$owner, $org] = $this->ownerAndOrg();

        $result = $this->as($owner)->withBody('{not json')->withHeaders(['Content-Type' => 'application/json'])->post('organizations/' . $org->slug);

        $result->assertStatus(400);
    }

    public function testInvitationFlowSendsAnEmailAndRequiresTheInvitedAccount(): void
    {
        $sent = [];
        $this->listen('organization-invitation-sent', static function ($org, $invitation) use (&$sent): void {
            $sent[] = $invitation->email;
        });
        [$owner, $org] = $this->ownerAndOrg();
        $invitee       = $this->userWithEmail('invitee@example.com');
        $impostor      = $this->userWithEmail('impostor@example.com');

        $payload = $this->payload($this->postJson($owner, 'organizations/' . $org->slug . '/invitations', ['email' => 'invitee@example.com', 'role' => 'admin']), 201);
        $this->assertArrayNotHasKey('token', $payload['invitation']);
        $this->assertSame(['invitee@example.com'], $sent);

        $mail = CapturingEmail::sentTo('invitee@example.com');
        $this->assertCount(1, $mail);
        $this->assertSame(1, preg_match('/token=([0-9a-f]{64})/', $mail[0]['body'], $match));
        $token = $match[1];
        $this->assertStringContainsString('Acme Inc', $mail[0]['subject']);

        $listed = $this->payload($this->as($owner)->get('organizations/' . $org->slug . '/invitations'), 200);
        $this->assertSame(['invitee@example.com'], array_column($listed['invitations'], 'email'));

        $info = $this->payload($this->as($impostor)->get('organizations/invitations/accept?token=' . $token), 200);
        $this->assertFalse($info['email_match']);
        $this->postJson($impostor, 'organizations/invitations/accept', ['token' => $token])->assertStatus(403);
        $this->assertFalse($impostor->belongsToOrganization($org));

        $accepted = $this->payload($this->postJson($invitee, 'organizations/invitations/accept', ['token' => $token]), 200);
        $this->assertSame('admin', $accepted['role']);
        $this->assertTrue($invitee->belongsToOrganization($org));

        $this->postJson($invitee, 'organizations/invitations/accept', ['token' => $token])->assertStatus(404);
    }

    public function testInvitationIsWithdrawnWhenTheEmailCannotBeSent(): void
    {
        [$owner, $org] = $this->ownerAndOrg();
        CapturingEmail::$failNext = true;

        $this->postJson($owner, 'organizations/' . $org->slug . '/invitations', ['email' => 'invitee@example.com'])->assertStatus(502);

        $this->assertSame([], $this->orgRepository()->pendingInvitations($org->id));
    }

    public function testAdminCannotInviteOwnersOrTouchOwners(): void
    {
        [$owner, $org] = $this->ownerAndOrg();
        $admin         = $this->userWithEmail('admin@example.com');
        $this->orgRepository()->addMember($org->id, (int) $admin->id, 'admin');

        $this->postJson($admin, 'organizations/' . $org->slug . '/invitations', ['email' => 'x@example.com', 'role' => 'owner'])->assertStatus(403);
        $this->postJson($admin, 'organizations/' . $org->slug . '/members/' . $owner->uuid . '/role', ['role' => 'member'])->assertStatus(403);
        $this->postJson($admin, 'organizations/' . $org->slug . '/members/' . $admin->uuid . '/role', ['role' => 'owner'])->assertStatus(403);
        $this->postJson($admin, 'organizations/' . $org->slug . '/members/' . $owner->uuid . '/remove')->assertStatus(403);
        $this->assertSame('owner', $owner->organizationRole($org));
    }

    public function testMemberManagementAndLastOwnerGuard(): void
    {
        [$owner, $org] = $this->ownerAndOrg();
        $member        = $this->userWithEmail('member@example.com');
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'member');

        $list = $this->payload($this->as($owner)->get('organizations/' . $org->slug . '/members?per_page=1&page=2'), 200);
        $this->assertSame(2, $list['total']);
        $this->assertCount(1, $list['members']);
        $this->assertSame('member@example.com', $list['members'][0]['email']);
        $this->assertSame($member->uuid, $list['members'][0]['user']);

        $this->postJson($owner, 'organizations/' . $org->slug . '/members/' . $member->uuid . '/role', ['role' => 'admin'])->assertStatus(200);
        $this->postJson($owner, 'organizations/' . $org->slug . '/members/' . $member->uuid . '/role', ['role' => 'galactic'])->assertStatus(422);
        $this->postJson($owner, 'organizations/' . $org->slug . '/members/' . $owner->uuid . '/role', ['role' => 'member'])->assertStatus(409);
        $this->postJson($owner, 'organizations/' . $org->slug . '/members/' . $owner->uuid . '/remove')->assertStatus(409);
        $this->postJson($owner, 'organizations/' . $org->slug . '/members/00000000-0000-0000-0000-000000000000/remove')->assertStatus(404);

        // A plain member may leave; the owner removes the other.
        $this->postJson($member, 'organizations/' . $org->slug . '/members/' . $member->uuid . '/remove')->assertStatus(200);
        $this->assertFalse($member->belongsToOrganization($org));
    }

    public function testSwitchRemembersTheOrganizationInTheSession(): void
    {
        [$owner, $org] = $this->ownerAndOrg();
        $foreign       = $this->organizationOwnedBy($this->userWithEmail('x@example.com'), 'Foreign');

        $this->postJson($owner, 'organizations/' . $foreign->slug . '/switch')->assertStatus(404);
        $this->postJson($owner, 'organizations/' . $org->slug . '/switch')->assertStatus(200);
        $this->assertSame($org->id, $_SESSION['auth_organization'] ?? null);
    }
}
