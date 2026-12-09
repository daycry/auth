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

use CodeIgniter\I18n\Time;
use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Exceptions\OrganizationException;
use Daycry\Auth\Models\OrganizationInvitationModel;
use Daycry\Auth\Models\OrganizationRepository;
use Tests\Support\DatabaseTestCase;
use Tests\Support\ListensToEvents;
use Tests\Support\Organizations\OrganizationFixtures;

/**
 * @internal
 */
final class OrganizationRepositoryTest extends DatabaseTestCase
{
    use ListensToEvents;
    use OrganizationFixtures;

    protected function setUp(): void
    {
        parent::setUp();
        $this->enableOrganizations();
    }

    protected function tearDown(): void
    {
        $this->stopListening();
        parent::tearDown();
    }

    /**
     * Asserts the callable throws an OrganizationException with the code.
     */
    private function assertRefused(int $code, callable $callable): void
    {
        try {
            $callable();
            $this->fail('Expected OrganizationException ' . $code);
        } catch (OrganizationException $e) {
            $this->assertSame($code, $e->getCode(), $e->getMessage());
        }
    }

    public function testCreateMakesTheCreatorOwnerWithUuidAndDerivedSlug(): void
    {
        $events = [];
        $this->listen('organization-created', static function ($org) use (&$events): void {
            $events[] = $org->slug;
        });

        $owner = $this->userWithEmail('owner@example.com');
        $org   = $this->orgRepository()->create(['name' => 'Ácme Inc!'], $owner);

        $this->assertSame('acme-inc', $org->slug);
        $this->assertMatchesRegularExpression('/^[0-9a-f-]{36}$/', (string) $org->uuid);
        $this->assertSame(OrganizationRoles::OWNER, $owner->organizationRole($org));
        $this->assertSame(['acme-inc'], $events);
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => OrganizationRepository::AUDIT_CREATED, 'user_id' => $owner->id]);

        $second = $this->orgRepository()->create(['name' => 'Acme Inc'], $owner);
        $this->assertSame('acme-inc-2', $second->slug);
    }

    public function testSlugValidationAndUniquenessIncludingDeletedOrganizations(): void
    {
        $org = $this->orgRepository()->create(['name' => 'Acme', 'slug' => 'acme']);
        $this->assertRefused(OrganizationException::SLUG_TAKEN, fn () => $this->orgRepository()->create(['name' => 'Other', 'slug' => 'ACME']));
        $this->assertRefused(OrganizationException::INVALID_INPUT, fn () => $this->orgRepository()->create(['name' => 'Bad', 'slug' => '-bad-']));
        $this->assertRefused(OrganizationException::INVALID_INPUT, fn () => $this->orgRepository()->create(['name' => 'Uuid', 'slug' => '01890a5d-ac96-774b-bcce-b302099a8057']));
        $this->assertRefused(OrganizationException::INVALID_INPUT, fn () => $this->orgRepository()->create(['name' => "Bad\x00name"]));
        $this->assertRefused(OrganizationException::INVALID_INPUT, fn () => $this->orgRepository()->create(['name' => '   ']));

        $this->orgRepository()->delete($org);
        $this->assertNull($this->orgRepository()->findByIdentifier('acme'));
        $this->assertRefused(OrganizationException::SLUG_TAKEN, fn () => $this->orgRepository()->create(['name' => 'Again', 'slug' => 'acme']));
    }

    public function testFindByIdentifierAcceptsUuidOrSlugOnly(): void
    {
        $org = $this->orgRepository()->create(['name' => 'Acme']);

        $this->assertSame($org->id, $this->orgRepository()->findByIdentifier((string) $org->uuid)?->id);
        $this->assertSame($org->id, $this->orgRepository()->findByIdentifier('ACME')?->id);
        $this->assertNull($this->orgRepository()->findByIdentifier((string) $org->id));
        $this->assertNull($this->orgRepository()->findByIdentifier(str_repeat('a', 101)));
    }

    public function testAddMemberValidatesRoleAndDuplicates(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');
        $org    = $this->organizationOwnedBy($owner);

        $this->assertRefused(OrganizationException::UNKNOWN_ROLE, fn () => $this->orgRepository()->addMember($org->id, (int) $member->id, 'superuser'));

        $membership = $this->orgRepository()->addMember($org->id, (int) $member->id, 'MEMBER', [], (int) $owner->id);
        $this->assertSame('member', $membership->role);
        $this->assertTrue($membership->isActive());
        $this->assertFalse($membership->isManaged());

        $this->assertRefused(OrganizationException::ALREADY_MEMBER, fn () => $this->orgRepository()->addMember($org->id, (int) $member->id, 'admin'));
    }

    public function testOnlyOwnersCanGrantOrTakeAwayTheOwnerRole(): void
    {
        $owner = $this->userWithEmail('owner@example.com');
        $admin = $this->userWithEmail('admin@example.com');
        $other = $this->userWithEmail('other@example.com');
        $org   = $this->organizationOwnedBy($owner);
        $this->orgRepository()->addMember($org->id, (int) $admin->id, 'admin');
        $this->orgRepository()->addMember($org->id, (int) $other->id, 'member');

        // An admin may not promote anyone (themselves included) to owner...
        $this->assertRefused(OrganizationException::OWNER_REQUIRED, fn () => $this->orgRepository()->setRole($org->id, (int) $admin->id, 'owner', (int) $admin->id));
        $this->assertRefused(OrganizationException::OWNER_REQUIRED, fn () => $this->orgRepository()->setRole($org->id, (int) $other->id, 'owner', (int) $admin->id));
        // ...nor demote, suspend or remove an owner, nor invite one.
        $this->assertRefused(OrganizationException::OWNER_REQUIRED, fn () => $this->orgRepository()->setRole($org->id, (int) $owner->id, 'member', (int) $admin->id));
        $this->assertRefused(OrganizationException::OWNER_REQUIRED, fn () => $this->orgRepository()->setStatus($org->id, (int) $owner->id, 'suspended', (int) $admin->id));
        $this->assertRefused(OrganizationException::OWNER_REQUIRED, fn () => $this->orgRepository()->removeMember($org->id, (int) $owner->id, (int) $admin->id));
        $this->assertRefused(OrganizationException::OWNER_REQUIRED, fn () => $this->orgRepository()->createInvitation($org->id, 'new@example.com', 'owner', (int) $admin->id));

        // An admin manages non-owner roles.
        $this->assertSame('admin', $this->orgRepository()->setRole($org->id, (int) $other->id, 'admin', (int) $admin->id)->role);
        // The owner can promote.
        $this->assertSame('owner', $this->orgRepository()->setRole($org->id, (int) $admin->id, 'owner', (int) $owner->id)->role);
    }

    public function testTheLastOwnerCannotBeRemovedDemotedOrSuspended(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $second = $this->userWithEmail('second@example.com');
        $org    = $this->organizationOwnedBy($owner);
        $this->orgRepository()->addMember($org->id, (int) $second->id, 'member');

        $this->assertRefused(OrganizationException::LAST_OWNER, fn () => $this->orgRepository()->setRole($org->id, (int) $owner->id, 'admin', (int) $owner->id));
        $this->assertRefused(OrganizationException::LAST_OWNER, fn () => $this->orgRepository()->setStatus($org->id, (int) $owner->id, 'suspended'));
        $this->assertRefused(OrganizationException::LAST_OWNER, fn () => $this->orgRepository()->removeMember($org->id, (int) $owner->id, (int) $owner->id));
        $this->assertRefused(OrganizationException::LAST_OWNER, fn () => $this->orgRepository()->removeMember($org->id, (int) $owner->id));
        $this->assertSame(1, $this->orgRepository()->countOwners($org->id));

        // With a second owner, the first one may step down and leave.
        $this->orgRepository()->setRole($org->id, (int) $second->id, 'owner', (int) $owner->id);
        $this->orgRepository()->setRole($org->id, (int) $owner->id, 'member', (int) $owner->id);
        $this->orgRepository()->removeMember($org->id, (int) $owner->id, (int) $owner->id);
        $this->assertNull($this->orgRepository()->membership($org->id, (int) $owner->id));
        $this->assertSame(1, $this->orgRepository()->countOwners($org->id));
    }

    public function testASuspendedOwnerDoesNotCountAsTheRemainingOwner(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $second = $this->userWithEmail('second@example.com');
        $org    = $this->organizationOwnedBy($owner);
        $this->orgRepository()->addMember($org->id, (int) $second->id, 'owner');
        $this->orgRepository()->setStatus($org->id, (int) $second->id, 'suspended');

        $this->assertSame(1, $this->orgRepository()->countOwners($org->id));
        $this->assertRefused(OrganizationException::LAST_OWNER, fn () => $this->orgRepository()->setRole($org->id, (int) $owner->id, 'member'));
    }

    public function testMembershipEventsAndAudit(): void
    {
        $seen = [];

        foreach (['organization-member-added', 'organization-member-removed', 'organization-member-role-changed'] as $event) {
            $this->listen($event, static function (...$args) use (&$seen, $event): void {
                $seen[] = $event;
            });
        }

        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');
        $org    = $this->organizationOwnedBy($owner);
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'member', [], (int) $owner->id);
        $this->orgRepository()->setRole($org->id, (int) $member->id, 'admin', (int) $owner->id);
        $this->orgRepository()->setRole($org->id, (int) $member->id, 'admin', (int) $owner->id);
        $this->orgRepository()->removeMember($org->id, (int) $member->id, (int) $owner->id);

        $this->assertSame(['organization-member-added', 'organization-member-added', 'organization-member-role-changed', 'organization-member-removed'], $seen);
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => OrganizationRepository::AUDIT_ROLE_CHANGED, 'user_id' => $member->id, 'actor_id' => $owner->id]);
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => OrganizationRepository::AUDIT_MEMBER_REMOVED, 'user_id' => $member->id]);
    }

    public function testInvitationTokensAreHashedSingleUseAndBoundToTheEmail(): void
    {
        $owner   = $this->userWithEmail('owner@example.com');
        $invitee = $this->userWithEmail('invitee@example.com');
        $other   = $this->userWithEmail('other@example.com');
        $org     = $this->organizationOwnedBy($owner);

        ['invitation' => $invitation, 'token' => $token] = $this->orgRepository()->createInvitation($org->id, ' Invitee@Example.com ', 'admin', (int) $owner->id);

        $this->assertSame('invitee@example.com', $invitation->email);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $token);
        $this->dontSeeInDatabase($this->tables['organization_invitations'], ['token' => $token]);
        $this->seeInDatabase($this->tables['organization_invitations'], ['token' => hash('sha256', $token)]);
        $this->assertArrayNotHasKey('token', $invitation->toPublicArray());

        $this->assertRefused(OrganizationException::INVITATION_MISMATCH, fn () => $this->orgRepository()->acceptInvitation($token, $other));
        $this->assertRefused(OrganizationException::INVITATION_INVALID, fn () => $this->orgRepository()->acceptInvitation(str_repeat('0', 64), $invitee));
        $this->assertRefused(OrganizationException::INVITATION_INVALID, fn () => $this->orgRepository()->acceptInvitation('not-a-token', $invitee));

        $membership = $this->orgRepository()->acceptInvitation($token, $invitee);
        $this->assertSame('admin', $membership->role);
        $this->assertTrue($invitee->belongsToOrganization($org));

        // Single use.
        $this->assertRefused(OrganizationException::INVITATION_INVALID, fn () => $this->orgRepository()->acceptInvitation($token, $invitee));
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => OrganizationRepository::AUDIT_INVITATION_ACCEPTED, 'user_id' => $invitee->id]);
    }

    public function testExpiredRevokedAndReplacedInvitationsCannotBeAccepted(): void
    {
        $owner   = $this->userWithEmail('owner@example.com');
        $invitee = $this->userWithEmail('invitee@example.com');
        $org     = $this->organizationOwnedBy($owner);

        $first  = $this->orgRepository()->createInvitation($org->id, 'invitee@example.com', 'member');
        $second = $this->orgRepository()->createInvitation($org->id, 'invitee@example.com', 'member');
        $this->assertNull($this->orgRepository()->findPendingInvitation($first['token']), 'A new invitation replaces the previous one.');
        $this->assertCount(1, $this->orgRepository()->pendingInvitations($org->id));

        $this->orgRepository()->revokeInvitation($org->id, (string) $second['invitation']->uuid);
        $this->assertRefused(OrganizationException::INVITATION_INVALID, fn () => $this->orgRepository()->acceptInvitation($second['token'], $invitee));

        $third = $this->orgRepository()->createInvitation($org->id, 'invitee@example.com', 'member');
        model(OrganizationInvitationModel::class)->update($third['invitation']->id, ['expires_at' => Time::now()->subSeconds(1)->toDateTimeString()]);
        $this->assertRefused(OrganizationException::INVITATION_INVALID, fn () => $this->orgRepository()->acceptInvitation($third['token'], $invitee));
        $this->assertFalse($invitee->belongsToOrganization($org));
    }

    public function testInvitationsOfADeletedOrganizationAreInvalid(): void
    {
        $owner   = $this->userWithEmail('owner@example.com');
        $invitee = $this->userWithEmail('invitee@example.com');
        $org     = $this->organizationOwnedBy($owner);
        $invite  = $this->orgRepository()->createInvitation($org->id, 'invitee@example.com', 'member');
        $this->orgRepository()->delete($org);

        $this->assertRefused(OrganizationException::INVITATION_INVALID, fn () => $this->orgRepository()->acceptInvitation($invite['token'], $invitee));
    }

    public function testInvitationRulesForExistingMembersAndLimits(): void
    {
        $this->enableOrganizations(['maxPendingInvitations' => 2]);
        $owner = $this->userWithEmail('owner@example.com');
        $org   = $this->organizationOwnedBy($owner);

        $this->assertRefused(OrganizationException::ALREADY_MEMBER, fn () => $this->orgRepository()->createInvitation($org->id, 'owner@example.com', 'member'));
        $this->assertRefused(OrganizationException::INVALID_INPUT, fn () => $this->orgRepository()->createInvitation($org->id, 'not-an-email', 'member'));
        $this->assertRefused(OrganizationException::UNKNOWN_ROLE, fn () => $this->orgRepository()->createInvitation($org->id, 'a@example.com', 'root'));

        $this->orgRepository()->createInvitation($org->id, 'a@example.com', 'member');
        $this->orgRepository()->createInvitation($org->id, 'b@example.com', 'member');
        $this->assertRefused(OrganizationException::LIMIT_REACHED, fn () => $this->orgRepository()->createInvitation($org->id, 'c@example.com', 'member'));
        // Re-inviting an already-invited address replaces it and stays within the limit.
        $this->orgRepository()->createInvitation($org->id, 'b@example.com', 'admin');
        $this->assertCount(2, $this->orgRepository()->pendingInvitations($org->id));
    }

    public function testAcceptingAsAnExistingMemberKeepsTheCurrentRole(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');
        $org    = $this->organizationOwnedBy($owner);
        $invite = $this->orgRepository()->createInvitation($org->id, 'member@example.com', 'admin');
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'member');
        $this->orgRepository()->setStatus($org->id, (int) $member->id, OrganizationMembership::STATUS_SUSPENDED);

        $membership = $this->orgRepository()->acceptInvitation($invite['token'], $member);

        $this->assertSame('member', $membership->role);
        $this->assertSame(OrganizationMembership::STATUS_SUSPENDED, $membership->status);
    }

    public function testRolesHonourWildcardsCaseInsensitively(): void
    {
        $roles = new OrganizationRoles([
            'owner'   => ['*'],
            'Manager' => ['Members.*', 'billing.view'],
            'viewer'  => ['organization.view'],
        ]);

        $this->assertTrue($roles->allows('owner', 'anything.at_all'));
        $this->assertTrue($roles->allows('manager', 'members.invite'));
        $this->assertTrue($roles->allows('MANAGER', 'MEMBERS.MANAGE'));
        $this->assertTrue($roles->allows('manager', 'nope.view', 'billing.view'));
        $this->assertFalse($roles->allows('manager', 'billing.update'));
        $this->assertFalse($roles->allows('viewer', 'members.view'));
        $this->assertFalse($roles->allows('ghost', 'organization.view'));
        $this->assertFalse($roles->allows('owner', ''));
    }

    public function testEraseUserRefusesTheLastOwnerOfAnOrganizationWithMembers(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');
        $org    = $this->organizationOwnedBy($owner);
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'member');

        $this->assertRefused(OrganizationException::LAST_OWNER, fn () => $this->orgRepository()->eraseUser((int) $owner->id, 'owner@example.com'));
        $this->assertInstanceOf(OrganizationMembership::class, $this->orgRepository()->membership($org->id, (int) $owner->id));
    }

    public function testEraseUserRemovesMembershipsInvitationsAndDeletesOrganizationsLeftEmpty(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');
        $solo   = $this->organizationOwnedBy($owner, 'Solo');
        $shared = $this->organizationOwnedBy($owner, 'Shared');
        $this->orgRepository()->createInvitation($shared->id, 'member@example.com', 'admin');
        $this->orgRepository()->addMember($shared->id, (int) $member->id, 'member');
        $this->orgRepository()->setRole($shared->id, (int) $member->id, 'owner');

        $this->orgRepository()->eraseUser((int) $member->id, 'member@example.com');
        $this->assertNull($this->orgRepository()->membership($shared->id, (int) $member->id));
        $this->dontSeeInDatabase($this->tables['organization_invitations'], ['email' => 'member@example.com']);

        $this->orgRepository()->eraseUser((int) $owner->id, 'owner@example.com');
        $this->assertNull($this->orgRepository()->findById($solo->id));
        $this->assertNull($this->orgRepository()->findById($shared->id));
    }
}
