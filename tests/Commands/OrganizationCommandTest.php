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

namespace Tests\Commands;

use Daycry\Auth\Commands\OrganizationCommand;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\DatabaseTestCase;
use Tests\Support\Organizations\OrganizationFixtures;

/**
 * @internal
 */
final class OrganizationCommandTest extends DatabaseTestCase
{
    use OrganizationFixtures;

    private MockInputOutput $io;

    protected function setUp(): void
    {
        parent::setUp();
        $this->enableOrganizations();
        $this->io = new MockInputOutput();
        OrganizationCommand::setInputOutput($this->io);
    }

    protected function tearDown(): void
    {
        OrganizationCommand::resetInputOutput();
        parent::tearDown();
    }

    public function testRefusesWhileDisabled(): void
    {
        setting('AuthOrganizations.enabled', false);

        command('auth:org list');

        $this->assertStringContainsString('Organizations are disabled', $this->io->getOutputs());
    }

    public function testCreateWithOwnerAndMemberLifecycle(): void
    {
        $owner  = $this->userWithEmail('owner@example.com');
        $member = $this->userWithEmail('member@example.com');

        command('auth:org create Acme --slug acme -e owner@example.com');
        $this->assertStringContainsString('Organization created: Acme (slug: acme', $this->io->getOutputs());
        $org = $this->orgRepository()->findByIdentifier('acme');
        $this->assertInstanceOf(Organization::class, $org);
        $this->assertSame('owner', $owner->organizationRole($org));

        command('auth:org add-user acme -e member@example.com --role admin');
        $this->assertSame('admin', $member->organizationRole($org));

        command('auth:org set-role acme member -e member@example.com');
        $this->assertSame('member', $member->organizationRole($org));

        command('auth:org set-role acme member -e owner@example.com');
        $this->assertStringContainsString('at least one owner', $this->io->getOutputs());
        $this->assertSame('owner', $owner->organizationRole($org));

        command('auth:org remove-user acme -e member@example.com');
        $this->assertFalse($member->belongsToOrganization($org));
    }

    public function testScimTokenIsShownOnceStoredHashedAndRevocable(): void
    {
        $org = $this->orgRepository()->create(['name' => 'Acme', 'slug' => 'acme']);

        command('auth:org scim-token acme --name Okta');
        $this->assertSame(1, preg_match('/(scim_[0-9a-f]{64})/', $this->io->getOutputs(), $match));
        $raw = $match[1];
        $this->dontSeeInDatabase($this->tables['scim_tokens'], ['token' => $raw]);
        $this->seeInDatabase($this->tables['scim_tokens'], ['token' => hash('sha256', $raw), 'organization_id' => $org->id, 'name' => 'Okta']);

        $token = service('scimTokenRepository')->findUsable($raw);
        $this->assertInstanceOf(ScimToken::class, $token);

        command('auth:org scim-revoke acme 00000000-0000-0000-0000-000000000000');
        $this->assertStringContainsString('SCIM token not found', $this->io->getOutputs());

        command('auth:org scim-revoke acme ' . $token->uuid);
        $this->assertStringContainsString('SCIM token revoked', $this->io->getOutputs());
        $this->assertNull(service('scimTokenRepository')->findUsable($raw));
    }

    public function testErrorsAreReported(): void
    {
        command('auth:org add-user missing -e nobody@example.com');
        $this->assertStringContainsString('Organization not found', $this->io->getOutputs());

        command('auth:org create');
        $this->assertStringContainsString('Usage: auth:org create', $this->io->getOutputs());

        command('auth:org explode');
        $this->assertStringContainsString('Unsupported action', $this->io->getOutputs());

        $this->orgRepository()->create(['name' => 'Acme', 'slug' => 'acme']);
        command('auth:org add-user acme -e ghost@example.com');
        $this->assertStringContainsString('User not found', $this->io->getOutputs());

        $this->userWithEmail('x@example.com');
        command('auth:org add-user acme -e x@example.com --role emperor');
        $this->assertStringContainsString('Unknown organization role', $this->io->getOutputs());
    }
}
