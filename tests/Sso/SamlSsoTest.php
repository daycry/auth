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

namespace Tests\Sso;

use CodeIgniter\Test\TestResponse;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Services\SsoManager;
use Tests\Support\ListensToEvents;
use Tests\Support\Sso\SamlTestIdp;
use Tests\Support\Sso\SsoTestCase;

/**
 * SP-initiated SAML 2.0 with real signatures (onelogin/php-saml).
 *
 * @internal
 */
final class SamlSsoTest extends SsoTestCase
{
    use ListensToEvents;

    private SsoConnection $saml;

    protected function setUp(): void
    {
        parent::setUp();
        $this->saml = $this->connection('saml', SamlTestIdp::connectionConfig(), ['jit_provisioning' => true]);
    }

    protected function tearDown(): void
    {
        $this->stopListening();
        parent::tearDown();
    }

    private function acs(): string
    {
        return url_to('sso-saml-acs', $this->saml->uuid);
    }

    private function audience(): string
    {
        return url_to('sso-saml-metadata', $this->saml->uuid);
    }

    /**
     * Starts the sign-in and returns the AuthnRequest id.
     */
    private function startLogin(string $query = ''): string
    {
        $result = $this->get('sso/' . $this->saml->uuid . $query);
        $result->assertRedirect();
        $this->assertStringStartsWith(SamlTestIdp::SSO_URL . '?SAMLRequest=', $result->getRedirectUrl());

        return (string) $this->flow()['request_id'];
    }

    /**
     * Posts a response built with the defaults for the pending request.
     *
     * @param array<string, mixed> $options
     */
    private function postResponse(array $options, array $extra = []): TestResponse
    {
        $saml = SamlTestIdp::response($options + [
            'destination' => $this->acs(),
            'audience'    => $this->audience(),
            'email'       => 'jane@acme.test',
        ]);

        return $this->continueSession()->post('sso/saml/' . $this->saml->uuid . '/acs', ['SAMLResponse' => $saml] + $extra);
    }

    private function assertRejected(TestResponse $result): void
    {
        $result->assertRedirectTo(url_to('sso-login'));
        $this->assertNull($this->loggedInUserId(), 'The user must not be signed in.');
    }

    public function testSuccessfulSignInProvisionsAManagedMember(): void
    {
        $events = [];
        $this->listen('sso-login', static function ($user, $org, $connection) use (&$events): void {
            $events[] = [$user->id, $org->slug, $connection];
        });

        $requestId = $this->startLogin('?return=/dashboard');
        $result    = $this->postResponse(['inResponseTo' => $requestId, 'groups' => ['Admins']]);

        $result->assertRedirectTo('/dashboard');
        $userId = $this->loggedInUserId();
        $this->assertNotNull($userId);
        $user = model(UserModel::class)->findById($userId);
        $this->assertInstanceOf(User::class, $user);
        $this->assertSame('jane@acme.test', $user->getEmail());

        $membership = $this->orgRepository()->membership($this->org->id, $userId);
        $this->assertInstanceOf(OrganizationMembership::class, $membership);
        $this->assertTrue($membership->isManaged());
        $this->assertSame(OrganizationMembership::SOURCE_SSO, $membership->managed_source);
        $this->assertSame('admin', $membership->role, 'IdP group mapping.');
        $this->seeInDatabase($this->tables['identities'], ['user_id' => $userId, 'type' => IdentityType::ssoConnection((string) $this->saml->uuid), 'secret' => 'idp-subject-1']);
        $this->assertSame([[$userId, 'acme', $this->saml->uuid]], $events);
        $this->assertSame($this->org->id, $_SESSION['auth_organization'] ?? null);
        $this->assertArrayNotHasKey(SsoManager::SESSION_FLOW, $_SESSION, 'The flow is single use.');
    }

    public function testUnsignedAssertionIsRejected(): void
    {
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'sign' => false]));
    }

    public function testAssertionSignedByAnotherKeyIsRejected(): void
    {
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'signWith' => 'attacker']));
    }

    public function testWrongAudienceIsRejected(): void
    {
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'audience' => 'https://other-sp.example.test/metadata']));
    }

    public function testWrongDestinationAndRecipientAreRejected(): void
    {
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'destination' => 'https://evil.example.test/acs']));
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'recipient' => 'https://evil.example.test/acs']));
    }

    public function testExpiredAssertionIsRejected(): void
    {
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'notOnOrAfter' => time() - 600, 'notBefore' => time() - 900]));
    }

    public function testWrongIssuerIsRejected(): void
    {
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'issuer' => 'https://rogue-idp.example.test']));
    }

    public function testWrongInResponseToIsRejected(): void
    {
        $this->startLogin();

        $this->assertRejected($this->postResponse(['inResponseTo' => '_not-the-request']));
    }

    public function testReplayedAssertionIsRejected(): void
    {
        $assertionId = '_replayed-assertion';
        $this->postResponse(['inResponseTo' => $this->startLogin(), 'assertionId' => $assertionId])->assertRedirect();
        $this->assertNotNull($this->loggedInUserId());

        $_SESSION = [];
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'assertionId' => $assertionId]));
    }

    public function testUnsolicitedResponsesAreRefusedUnlessIdpInitiatedIsAllowed(): void
    {
        // No pending flow: the cross-site POST is first re-posted from this site.
        $bounce = $this->post('sso/saml/' . $this->saml->uuid . '/acs', ['SAMLResponse' => 'PHNhbWw+', 'RelayState' => '/x']);
        $bounce->assertStatus(200);
        $this->assertStringContainsString('name="_sso_bounce"', (string) $bounce->response()->getBody());
        $this->assertStringContainsString('value="PHNhbWw&#x2B;"', (string) $bounce->response()->getBody());
        $this->assertNull($this->loggedInUserId());

        $this->assertRejected($this->postResponse([], ['_sso_bounce' => '1']));

        service('ssoConnectionRepository')->update($this->saml, ['config' => SamlTestIdp::connectionConfig(['allow_idp_initiated' => true])]);
        $result = $this->postResponse([], ['_sso_bounce' => '1', 'RelayState' => 'https://evil.example.test/']);
        $result->assertRedirectTo(config('Auth')->loginRedirect());
        $this->assertNotNull($this->loggedInUserId());
    }

    public function testEmailOutsideTheConnectionDomainsIsNeitherLinkedNorProvisioned(): void
    {
        $this->userWithEmail('victim@other.test');

        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'email' => 'victim@other.test']));
        $this->dontSeeInDatabase($this->tables['identities'], ['type' => IdentityType::ssoConnection((string) $this->saml->uuid)]);
    }

    public function testExistingAccountIsLinkedWhenTheDomainMatches(): void
    {
        $existing = $this->userWithEmail('jane@acme.test');

        $this->postResponse(['inResponseTo' => $this->startLogin()])->assertRedirect();

        $this->assertSame((int) $existing->id, $this->loggedInUserId());
        $membership = $this->orgRepository()->membership($this->org->id, (int) $existing->id);
        $this->assertInstanceOf(OrganizationMembership::class, $membership);
        $this->assertFalse($membership->isManaged(), 'A linked account is not managed by the organization.');
    }

    public function testJitDisabledRefusesUnknownUsersButAdmitsExistingMembers(): void
    {
        service('ssoConnectionRepository')->update($this->saml, ['jit_provisioning' => false]);

        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin()]));
        $this->assertNull(model(UserModel::class)->findByCredentials(['email' => 'jane@acme.test']));

        $member = $this->userWithEmail('jane@acme.test');
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'nameId' => 'subject-2']));
        $this->dontSeeInDatabase($this->tables['identities'], ['user_id' => $member->id, 'type' => IdentityType::ssoConnection((string) $this->saml->uuid)]);

        $this->orgRepository()->addMember($this->org->id, (int) $member->id, 'member');
        $this->postResponse(['inResponseTo' => $this->startLogin(), 'nameId' => 'subject-3'])->assertRedirect();
        $this->assertSame((int) $member->id, $this->loggedInUserId());
    }

    public function testBannedUsersAndSuspendedMembersAreRefused(): void
    {
        $user = $this->userWithEmail('jane@acme.test');
        $this->orgRepository()->addMember($this->org->id, (int) $user->id, 'member');
        $user->ban('Nope');

        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin()]));

        $user->unBan();
        $this->orgRepository()->setStatus($this->org->id, (int) $user->id, 'suspended');
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin()]));
    }

    public function testTransientNameIdIsRejected(): void
    {
        $this->assertRejected($this->postResponse(['inResponseTo' => $this->startLogin(), 'nameIdFormat' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient']));
    }

    public function testMetadataAndDisabledConnection(): void
    {
        $metadata = $this->get('sso/saml/' . $this->saml->uuid . '/metadata');
        $metadata->assertStatus(200);
        $this->assertStringContainsString('entityID="' . $this->audience() . '"', (string) $metadata->response()->getBody());
        $this->assertStringContainsString($this->acs(), (string) $metadata->response()->getBody());

        service('ssoConnectionRepository')->update($this->saml, ['enabled' => false]);
        $this->get('sso/' . $this->saml->uuid)->assertStatus(404);
        $this->get('sso/00000000-0000-0000-0000-000000000000')->assertStatus(404);
    }
}
