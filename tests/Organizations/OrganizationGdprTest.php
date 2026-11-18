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

use Daycry\Auth\Exceptions\OrganizationException;
use Tests\Support\DatabaseTestCase;
use Tests\Support\Organizations\OrganizationFixtures;

/**
 * Data export and GDPR erasure of organization memberships.
 *
 * @internal
 */
final class OrganizationGdprTest extends DatabaseTestCase
{
    use OrganizationFixtures;

    protected function setUp(): void
    {
        parent::setUp();
        $this->enableOrganizations();
    }

    public function testExportIncludesMembershipsOnlyWhileEnabled(): void
    {
        $owner = $this->userWithEmail('owner@example.com');
        $org   = $this->organizationOwnedBy($owner);
        $this->orgRepository()->updateMembership($org->id, (int) $owner->id, ['external_id' => 'ext-1', 'profile' => ['displayName' => 'Owner']]);

        $export = service('userDataExporter')->export($owner);
        $this->assertSame($org->uuid, $export['organizations'][0]['organization']);
        $this->assertSame('owner', $export['organizations'][0]['role']);
        $this->assertSame('ext-1', $export['organizations'][0]['external_id']);
        $this->assertSame(['displayName' => 'Owner'], $export['organizations'][0]['profile']);

        setting('AuthOrganizations.enabled', false);
        $this->assertArrayNotHasKey('organizations', service('userDataExporter')->export($owner));
    }

    public function testAnonymizeRemovesMembershipsAndInvitations(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');
        $org    = $this->organizationOwnedBy($owner);
        $this->orgRepository()->createInvitation($org->id, 'member@example.com', 'admin');
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'member');

        service('userAnonymizer')->anonymize($member, 'cli');

        $this->assertNull($this->orgRepository()->membership($org->id, (int) $member->id));
        $this->dontSeeInDatabase($this->tables['organization_invitations'], ['email' => 'member@example.com']);
        $this->seeInDatabase($this->tables['users'], ['id' => $member->id, 'username' => 'deleted_' . $member->id]);
    }

    public function testAnonymizingTheLastOwnerIsRefusedAndChangesNothing(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');
        $org    = $this->organizationOwnedBy($owner);
        $this->orgRepository()->addMember($org->id, (int) $member->id, 'member');

        try {
            service('userAnonymizer')->anonymize($owner, 'cli');
            $this->fail('The last owner must be refused.');
        } catch (OrganizationException $e) {
            $this->assertSame(OrganizationException::LAST_OWNER, $e->getCode());
        }

        $this->assertSame('owner', $owner->organizationRole($org));
        $this->seeInDatabase($this->tables['identities'], ['user_id' => $owner->id, 'secret' => 'owner@example.com']);
    }

    public function testAnonymizingTheOnlyMemberDeletesTheOrganization(): void
    {
        $owner = $this->userWithEmail('owner@example.com');
        $org   = $this->organizationOwnedBy($owner);

        service('userAnonymizer')->anonymize($owner, 'cli');

        $this->assertNull($this->orgRepository()->findById($org->id));
    }
}
