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

use CodeIgniter\I18n\Time;
use CodeIgniter\Test\FeatureTestTrait;
use CodeIgniter\Test\TestResponse;
use Config\Services;
use Daycry\Auth\Auth as AuthService;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\RememberModel;
use Daycry\Auth\Models\ScimTokenModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Services\ScimProvisioner;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Support\ComposableUserProvider;
use Tests\Support\DatabaseTestCase;
use Tests\Support\ListensToEvents;
use Tests\Support\Organizations\OrganizationFixtures;
use Tests\Support\ProvisionedUser;

/**
 * @internal
 */
final class ScimControllerTest extends DatabaseTestCase
{
    use FeatureTestTrait;
    use ListensToEvents;
    use OrganizationFixtures;

    private Organization $org;
    private Organization $otherOrg;
    private string $token;
    private string $otherToken;

    protected function setUp(): void
    {
        parent::setUp();
        $this->enableOrganizations(['scimEnabled' => true]);

        $routes = service('routes');
        (new AuthService(config('Auth')))->routes($routes);
        Services::injectMock('routes', $routes);

        $this->org        = $this->orgRepository()->create(['name' => 'Acme', 'slug' => 'acme']);
        $this->otherOrg   = $this->orgRepository()->create(['name' => 'Globex', 'slug' => 'globex']);
        $this->token      = service('scimTokenRepository')->issue($this->org->id, 'Okta')['raw'];
        $this->otherToken = service('scimTokenRepository')->issue($this->otherOrg->id, 'Entra')['raw'];
    }

    protected function tearDown(): void
    {
        $this->stopListening();
        parent::tearDown();
    }

    private function scim(string $method, string $uri, ?array $body = null, ?string $token = null): TestResponse
    {
        Services::resetSingle('scimProvisioner');
        $headers = ['Authorization' => 'Bearer ' . ($token ?? $this->token), 'Accept' => 'application/scim+json'];
        $request = $this->withHeaders($headers + ($body !== null ? ['Content-Type' => 'application/scim+json'] : []));
        if ($body !== null) {
            $request = $request->withBody(json_encode($body));
        }

        return $request->call(strtoupper($method), $uri);
    }

    private function json(TestResponse $result, int $status): array
    {
        $this->assertSame($status, $result->response()->getStatusCode(), (string) $result->response()->getBody());

        return json_decode((string) $result->response()->getBody(), true) ?? [];
    }

    private function scimError(TestResponse $result, int $status, ?string $scimType = null): void
    {
        $body = $this->json($result, $status);
        $this->assertSame(['urn:ietf:params:scim:api:messages:2.0:Error'], $body['schemas']);
        $this->assertSame((string) $status, $body['status']);
        $this->assertSame($scimType, $body['scimType'] ?? null);
    }

    private function createUser(string $email, array $extra = [], ?string $token = null): array
    {
        return $this->json($this->scim('post', 'scim/v2/Users', [
            'schemas'  => [ScimProvisioner::SCHEMA_USER],
            'userName' => $email,
            'name'     => ['givenName' => 'Ann', 'familyName' => 'Smith'],
            'emails'   => [['value' => $email, 'type' => 'work', 'primary' => true]],
            'active'   => true,
        ] + $extra, $token), 201);
    }

    private function patch(string $id, array $operations, ?string $token = null): TestResponse
    {
        return $this->scim('patch', 'scim/v2/Users/' . $id, ['schemas' => [ScimProvisioner::SCHEMA_PATCH], 'Operations' => $operations], $token);
    }

    private function userByUuid(string $uuid): User
    {
        return model(UserModel::class)->where('uuid', $uuid)->first();
    }

    public function testDisabledScimIsNotRoutedAndAnswers404(): void
    {
        setting('AuthOrganizations.scimEnabled', false);
        $routes = Services::routes(false);
        (new AuthService(config('Auth')))->routes($routes);
        $this->assertArrayNotHasKey('scim/v2/Users', $routes->getRoutes('GET'));

        $this->scimError($this->scim('get', 'scim/v2/Users'), 404);
    }

    public function testAuthenticationFailures(): void
    {
        $this->scimError($this->withHeaders([])->get('scim/v2/Users'), 401);
        $result = $this->scim('get', 'scim/v2/Users', null, 'scim_' . str_repeat('a', 64));
        $this->scimError($result, 401);
        $this->assertSame('Bearer realm="scim"', $result->response()->getHeaderLine('WWW-Authenticate'));
        $this->scimError($this->scim('get', 'scim/v2/Users', null, 'not-a-token'), 401);

        $issued = service('scimTokenRepository')->issue($this->org->id, 'Old');
        service('scimTokenRepository')->revoke($this->org->id, (string) $issued['token']->uuid);
        $this->scimError($this->scim('get', 'scim/v2/Users', null, $issued['raw']), 401);

        $expiring = service('scimTokenRepository')->issue($this->org->id, 'Short', 60);
        model(ScimTokenModel::class)->update($expiring['token']->id, ['expires_at' => Time::now()->subSeconds(1)->toDateTimeString()]);
        $this->scimError($this->scim('get', 'scim/v2/Users', null, $expiring['raw']), 401);

        $this->orgRepository()->delete($this->otherOrg);
        $this->scimError($this->scim('get', 'scim/v2/Users', null, $this->otherToken), 401);
    }

    public function testInvalidTokensAreThrottledPerClient(): void
    {
        for ($i = 0; $i < 20; $i++) {
            $this->scim('get', 'scim/v2/Users', null, 'scim_' . str_repeat('b', 64));
        }

        $result = $this->scim('get', 'scim/v2/Users', null, 'scim_' . str_repeat('b', 64));
        $this->scimError($result, 429);
        $this->assertNotSame('', $result->response()->getHeaderLine('Retry-After'));
    }

    public function testValidTokensAreThrottledPerToken(): void
    {
        setting('AuthOrganizations.scimRateLimit', 2);
        $this->json($this->scim('get', 'scim/v2/Users'), 200);
        $this->json($this->scim('get', 'scim/v2/Users'), 200);
        $this->scimError($this->scim('get', 'scim/v2/Users'), 429);
        $this->json($this->scim('get', 'scim/v2/Users', null, $this->otherToken), 200);
    }

    public function testDiscoveryEndpoints(): void
    {
        $result = $this->scim('get', 'scim/v2/ServiceProviderConfig');
        $config = $this->json($result, 200);
        $this->assertStringStartsWith('application/scim+json', $result->response()->getHeaderLine('Content-Type'));
        $this->assertTrue($config['patch']['supported']);
        $this->assertFalse($config['bulk']['supported']);

        $types = $this->json($this->scim('get', 'scim/v2/ResourceTypes'), 200);
        $this->assertSame(['User', 'Group'], array_column($types['Resources'], 'id'));
        $this->json($this->scim('get', 'scim/v2/ResourceTypes/User'), 200);
        $this->scimError($this->scim('get', 'scim/v2/ResourceTypes/Nope'), 404);

        $schemas = $this->json($this->scim('get', 'scim/v2/Schemas'), 200);
        $this->assertSame(2, $schemas['totalResults']);
        $this->json($this->scim('get', 'scim/v2/Schemas/' . ScimProvisioner::SCHEMA_USER), 200);
    }

    #[TestWith([false])]
    #[TestWith([true])]
    public function testCreateProvisionsAManagedPasswordlessAccount(bool $customProvider): void
    {
        if ($customProvider) {
            $this->injectMockAttributes(['userProvider' => ComposableUserProvider::class]);
        }

        $events = [];
        $this->listen('scim-user-created', static function ($org, User $user) use (&$events): void {
            $events[] = $user;
        });

        $result   = $this->scim('post', 'scim/v2/Users', ['schemas' => [ScimProvisioner::SCHEMA_USER], 'userName' => 'New.Hire@Acme.test', 'externalId' => 'okta-1', 'displayName' => 'New Hire']);
        $resource = $this->json($result, 201);

        $this->assertSame('new.hire@acme.test', $resource['userName']);
        $this->assertSame('okta-1', $resource['externalId']);
        $this->assertTrue($resource['active']);
        $this->assertSame('member', $resource['groups'][0]['value']);
        $this->assertSame($resource['meta']['location'], $result->response()->getHeaderLine('Location'));
        $this->assertSame($resource, $this->json($this->scim('get', 'scim/v2/Users/' . $resource['id']), 200));
        $list = $this->json($this->scim('get', 'scim/v2/Users'), 200);
        $this->assertContains($resource['id'], array_column($list['Resources'], 'id'));

        $user       = $this->userByUuid($resource['id']);
        $membership = $this->orgRepository()->membership($this->org->id, (int) $user->id);
        $this->assertInstanceOf(OrganizationMembership::class, $membership);
        $this->assertTrue($membership->isManaged());
        $this->assertSame('scim', $membership->managed_source);
        $this->assertTrue(service('passwords')->verify('', (string) $user->getEmailIdentity()->secret2), 'Provisioned accounts have no usable password.');
        $this->assertCount(1, $events);
        if ($customProvider) {
            $this->assertInstanceOf(ProvisionedUser::class, $events[0]);
        }

        $this->assertSame($user->id, $events[0]->id);
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => ScimProvisioner::AUDIT_USER_CREATED, 'user_id' => $user->id]);

        $this->scimError($this->scim('post', 'scim/v2/Users', ['userName' => 'new.hire@acme.test']), 409, 'uniqueness');
        $this->scimError($this->scim('post', 'scim/v2/Users', ['userName' => 'other@acme.test', 'externalId' => 'okta-1']), 409, 'uniqueness');
        $this->scimError($this->scim('post', 'scim/v2/Users', ['userName' => 'not-an-email']), 400, 'invalidValue');
        $this->scimError($this->scim('post', 'scim/v2/Users', ['schemas' => ['urn:wrong'], 'userName' => 'x@acme.test']), 400, 'invalidSyntax');
    }

    public function testCreateLinksAnExistingAccountWithoutTakingItOver(): void
    {
        $existing = $this->userWithEmail('existing@example.com', 'Original-Password-1');
        $hash     = $existing->getEmailIdentity()->secret2;

        $resource = $this->createUser('existing@example.com', ['displayName' => 'Linked']);

        $this->assertSame($existing->uuid, $resource['id']);
        $membership = $this->orgRepository()->membership($this->org->id, (int) $existing->id);
        $this->assertInstanceOf(OrganizationMembership::class, $membership);
        $this->assertFalse($membership->isManaged());
        $fresh = model(UserModel::class)->findById($existing->id);
        $this->assertSame($existing->username, $fresh->username);
        $this->assertInstanceOf(User::class, $fresh);
        $this->assertSame($hash, $fresh->getEmailIdentity()->secret2, 'The password must not change.');
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => ScimProvisioner::AUDIT_USER_LINKED, 'user_id' => $existing->id]);
    }

    public function testListFilteringAndPagination(): void
    {
        $a = $this->createUser('a@acme.test', ['externalId' => 'ext-a"1']);
        $this->createUser('b@acme.test');
        $this->createUser('c@acme.test');
        $foreign = $this->createUser('foreign@globex.test', [], $this->otherToken);

        $all = $this->json($this->scim('get', 'scim/v2/Users'), 200);
        $this->assertSame(3, $all['totalResults']);
        $this->assertSame(['urn:ietf:params:scim:api:messages:2.0:ListResponse'], $all['schemas']);

        $page = $this->json($this->scim('get', 'scim/v2/Users?startIndex=2&count=1'), 200);
        $this->assertSame(3, $page['totalResults']);
        $this->assertSame(2, $page['startIndex']);
        $this->assertSame(['b@acme.test'], array_column($page['Resources'], 'userName'));

        $countOnly = $this->json($this->scim('get', 'scim/v2/Users?count=0'), 200);
        $this->assertSame([], $countOnly['Resources']);

        $byName = $this->json($this->scim('get', 'scim/v2/Users?filter=' . rawurlencode('userName eq "A@acme.test"')), 200);
        $this->assertSame([$a['id']], array_column($byName['Resources'], 'id'));
        $byExternal = $this->json($this->scim('get', 'scim/v2/Users?filter=' . rawurlencode('externalId eq "ext-a\"1"')), 200);
        $this->assertSame([$a['id']], array_column($byExternal['Resources'], 'id'));
        $qualified   = ScimProvisioner::SCHEMA_USER . ':externalId eq "ext-a\"1"';
        $byQualified = $this->json($this->scim('get', 'scim/v2/Users?filter=' . rawurlencode($qualified)), 200);
        $this->assertSame([$a['id']], array_column($byQualified['Resources'], 'id'));

        // Another organization's member is invisible, even by exact userName.
        $hidden = $this->json($this->scim('get', 'scim/v2/Users?filter=' . rawurlencode('userName eq "foreign@globex.test"')), 200);
        $this->assertSame(0, $hidden['totalResults']);
        $this->scimError($this->scim('get', 'scim/v2/Users/' . $foreign['id']), 404);

        $this->scimError($this->scim('get', 'scim/v2/Users?filter=' . rawurlencode('userName co "a"')), 400, 'invalidFilter');
        $this->scimError($this->scim('get', 'scim/v2/Users?filter=' . rawurlencode('password eq "x"')), 400, 'invalidFilter');
    }

    public function testCrossOrganizationMutationsAreImpossible(): void
    {
        $victim = $this->createUser('victim@acme.test');

        $this->scimError($this->patch($victim['id'], [['op' => 'replace', 'path' => 'active', 'value' => false]], $this->otherToken), 404);
        $this->scimError($this->scim('put', 'scim/v2/Users/' . $victim['id'], ['userName' => 'evil@globex.test'], $this->otherToken), 404);
        $this->scimError($this->scim('delete', 'scim/v2/Users/' . $victim['id'], null, $this->otherToken), 404);

        $user = $this->userByUuid($victim['id']);
        $this->assertTrue($this->orgRepository()->membership($this->org->id, (int) $user->id)->isActive());
        $this->assertSame('victim@acme.test', $user->getEmail());
    }

    public function testDeactivatingAManagedUserEndsItsSessions(): void
    {
        $resource = $this->createUser('managed@acme.test');
        $user     = $this->userByUuid($resource['id']);
        model(RememberModel::class)->rememberUser($user, 'selector', hash('sha256', 'validator'), Time::now()->addDays(1)->toDateTimeString());

        $patched = $this->json($this->patch($resource['id'], [['op' => 'Replace', 'path' => 'active', 'value' => 'False']]), 200);

        $this->assertFalse($patched['active']);
        $this->assertSame(OrganizationMembership::STATUS_SUSPENDED, $this->orgRepository()->membership($this->org->id, (int) $user->id)->status);
        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['user_id' => $user->id]);
        $this->assertSame(1, (int) model(UserModel::class)->findById($user->id)->token_version);
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => ScimProvisioner::AUDIT_USER_SUSPENDED, 'user_id' => $user->id]);

        $this->assertTrue($this->json($this->patch($resource['id'], [['op' => 'replace', 'value' => ['active' => true]]]), 200)['active']);
    }

    public function testDeactivatingALinkedUserOnlySuspendsTheMembership(): void
    {
        $existing = $this->userWithEmail('linked@example.com');
        model(RememberModel::class)->rememberUser($existing, 'selector2', hash('sha256', 'validator'), Time::now()->addDays(1)->toDateTimeString());
        $resource = $this->createUser('linked@example.com');

        $this->json($this->patch($resource['id'], [['op' => 'replace', 'path' => 'active', 'value' => false]]), 200);

        $this->seeInDatabase($this->tables['remember_tokens'], ['user_id' => $existing->id]);
        $fresh = model(UserModel::class)->findById($existing->id);
        $this->assertSame(0, (int) ($fresh->token_version ?? 0));
        $this->assertInstanceOf(User::class, $fresh);
        $this->assertFalse($fresh->isBanned());
    }

    public function testEmailChangesApplyOnlyToManagedAccounts(): void
    {
        $managed = $this->createUser('managed@acme.test');
        $this->userWithEmail('taken@acme.test');
        $linked = $this->createUser($this->userWithEmail('linked@example.com')->getEmail());

        $changed = $this->json($this->patch($managed['id'], [['op' => 'replace', 'path' => 'emails[type eq "work"].value', 'value' => 'renamed@acme.test']]), 200);
        $this->assertSame('renamed@acme.test', $changed['userName']);
        $this->scimError($this->patch($managed['id'], [['op' => 'replace', 'path' => 'userName', 'value' => 'taken@acme.test']]), 409, 'uniqueness');

        $ignored = $this->json($this->patch($linked['id'], [['op' => 'replace', 'path' => 'userName', 'value' => 'hijack@acme.test']]), 200);
        $this->assertSame('linked@example.com', $ignored['userName']);
        $this->assertSame('linked@example.com', $this->userByUuid($linked['id'])->getEmail());
        $this->seeInDatabase($this->tables['audit_logs'], ['event_type' => ScimProvisioner::AUDIT_CHANGE_IGNORED]);
    }

    public function testManagedAccountSharedWithAnotherOrganizationKeepsGlobalSignIn(): void
    {
        $managed = $this->createUser('shared@acme.test');
        $this->createUser('shared@acme.test', [], $this->otherToken);

        $updated = $this->json($this->patch($managed['id'], [
            ['op' => 'replace', 'path' => 'userName', 'value' => 'renamed@acme.test'],
            ['op' => 'replace', 'path' => 'active', 'value' => false],
        ]), 200);
        $this->assertSame('shared@acme.test', $updated['userName']);
        $this->assertFalse($updated['active']);

        $other = $this->json($this->scim('get', 'scim/v2/Users/' . $managed['id'], null, $this->otherToken), 200);
        $this->assertSame('shared@acme.test', $other['userName']);
        $this->assertTrue($other['active']);
        $this->assertSame(0, (int) $this->userByUuid($managed['id'])->token_version);
    }

    public function testPatchSemanticsAndProfileAttributes(): void
    {
        $resource = $this->createUser('ann@acme.test');

        $result = $this->json($this->patch($resource['id'], [
            ['op' => 'add', 'path' => 'name.familyName', 'value' => 'Jones'],
            ['op' => 'replace', 'path' => 'displayName', 'value' => 'Ann J.'],
            ['op' => 'replace', 'value' => ['externalId' => 'e-9', 'name.givenName' => 'Annie']],
            ['op' => 'replace', 'path' => ScimProvisioner::SCHEMA_USER . ':displayName', 'value' => 'Annie J.'],
        ]), 200);

        $this->assertSame(['givenName' => 'Annie', 'familyName' => 'Jones'], $result['name']);
        $this->assertSame('Annie J.', $result['displayName']);
        $this->assertSame('e-9', $result['externalId']);

        $removed = $this->json($this->patch($resource['id'], [['op' => 'remove', 'path' => 'displayName'], ['op' => 'remove', 'path' => 'externalId']]), 200);
        $this->assertArrayNotHasKey('displayName', $removed);
        $this->assertArrayNotHasKey('externalId', $removed);
    }

    public function testRejectedUserPatchRollsBackEarlierProfileChanges(): void
    {
        $managed = $this->createUser('managed@acme.test');
        $this->userWithEmail('taken@acme.test');

        $this->scimError($this->patch($managed['id'], [
            ['op' => 'replace', 'path' => 'displayName', 'value' => 'Partial update'],
            ['op' => 'replace', 'path' => 'userName', 'value' => 'taken@acme.test'],
        ]), 409, 'uniqueness');

        $current = $this->json($this->scim('get', 'scim/v2/Users/' . $managed['id']), 200);
        $this->assertSame('managed@acme.test', $current['userName']);
        $this->assertArrayNotHasKey('displayName', $current);
    }

    public function testMalformedPatchRequests(): void
    {
        $resource = $this->createUser('ann@acme.test');
        $uri      = 'scim/v2/Users/' . $resource['id'];

        $this->scimError($this->scim('patch', $uri, ['schemas' => [ScimProvisioner::SCHEMA_PATCH]]), 400, 'invalidSyntax');
        $this->scimError($this->scim('patch', $uri, ['schemas' => ['urn:nope'], 'Operations' => [['op' => 'replace', 'path' => 'active', 'value' => true]]]), 400, 'invalidSyntax');
        $this->scimError($this->patch($resource['id'], [['op' => 'move', 'path' => 'active', 'value' => true]]), 400, 'invalidSyntax');
        $this->scimError($this->patch($resource['id'], [['op' => 'replace', 'path' => 'password', 'value' => 'x']]), 400, 'invalidPath');
        $this->scimError($this->patch($resource['id'], [['op' => 'replace', 'path' => 'groups', 'value' => []]]), 400, 'invalidPath');
        $this->scimError($this->patch($resource['id'], [['op' => 'replace', 'path' => 'active', 'value' => 'maybe']]), 400, 'invalidValue');
        $this->scimError($this->patch($resource['id'], [['op' => 'remove', 'path' => 'active']]), 400, 'mutability');
        $this->scimError($this->patch($resource['id'], [['op' => 'remove']]), 400, 'noTarget');
        $this->scimError($this->patch($resource['id'], [['op' => 'replace', 'path' => 'active']]), 400, 'invalidSyntax');

        $raw = $this->withHeaders(['Authorization' => 'Bearer ' . $this->token, 'Content-Type' => 'application/scim+json'])->withBody('{broken')->call('PATCH', $uri);
        $this->scimError($raw, 400, 'invalidSyntax');
        $list = $this->withHeaders(['Authorization' => 'Bearer ' . $this->token, 'Content-Type' => 'application/scim+json'])->withBody('[1,2]')->call('POST', 'scim/v2/Users');
        $this->scimError($list, 400, 'invalidSyntax');

        // Nothing was applied by the rejected requests.
        $this->assertTrue($this->json($this->scim('get', $uri), 200)['active']);
    }

    public function testPutReplacesTheOrganizationScopedAttributes(): void
    {
        $resource = $this->createUser('ann@acme.test', ['externalId' => 'x-1', 'displayName' => 'Ann']);

        $replaced = $this->json($this->scim('put', 'scim/v2/Users/' . $resource['id'], [
            'schemas'  => [ScimProvisioner::SCHEMA_USER],
            'userName' => 'ann@acme.test',
            'name'     => ['givenName' => 'Ann'],
            'active'   => true,
        ]), 200);

        $this->assertSame(['givenName' => 'Ann'], $replaced['name']);
        $this->assertArrayNotHasKey('externalId', $replaced);
        $this->assertArrayNotHasKey('displayName', $replaced);
    }

    public function testDeleteRemovesTheMembershipButNeverTheAccount(): void
    {
        $managed = $this->createUser('managed@acme.test');
        $linked  = $this->createUser($this->userWithEmail('linked@example.com')->getEmail());

        $this->assertSame(204, $this->scim('delete', 'scim/v2/Users/' . $managed['id'])->response()->getStatusCode());
        $this->assertSame(204, $this->scim('delete', 'scim/v2/Users/' . $linked['id'])->response()->getStatusCode());

        $managedUser = $this->userByUuid($managed['id']);
        $this->assertNull($this->orgRepository()->membership($this->org->id, (int) $managedUser->id));
        $this->assertSame(1, (int) $managedUser->token_version, 'A managed account is signed out everywhere.');
        $this->assertSame(0, (int) ($this->userByUuid($linked['id'])->token_version ?? 0), 'A linked account keeps its sessions.');
        $this->scimError($this->scim('delete', 'scim/v2/Users/' . $managed['id']), 404);
    }

    public function testTheLastOwnerCannotBeDeprovisioned(): void
    {
        $owner = $this->userWithEmail('owner@acme.test');
        $this->orgRepository()->addMember($this->org->id, (int) $owner->id, 'owner');

        $this->scimError($this->patch((string) $owner->uuid, [['op' => 'replace', 'path' => 'active', 'value' => false]]), 400, 'mutability');
        $this->scimError($this->scim('delete', 'scim/v2/Users/' . $owner->uuid), 400, 'mutability');
        $this->assertSame('owner', $owner->organizationRole($this->org));
    }

    public function testGroupsMapToRolesExceptOwner(): void
    {
        $a     = $this->createUser('a@acme.test');
        $b     = $this->createUser('b@acme.test');
        $owner = $this->userWithEmail('owner@acme.test');
        $this->orgRepository()->addMember($this->org->id, (int) $owner->id, 'owner');
        $foreign = $this->createUser('f@globex.test', [], $this->otherToken);

        $groups = $this->json($this->scim('get', 'scim/v2/Groups?excludedAttributes=members'), 200);
        $this->assertSame(['admin', 'member'], array_column($groups['Resources'], 'id'));
        $this->assertArrayNotHasKey('members', $groups['Resources'][0]);
        $this->scimError($this->scim('get', 'scim/v2/Groups/owner'), 404);

        $patch = static fn (array $ops): array => ['schemas' => [ScimProvisioner::SCHEMA_PATCH], 'Operations' => $ops];
        $admin = $this->json($this->scim('patch', 'scim/v2/Groups/admin', $patch([['op' => 'add', 'path' => 'members', 'value' => [['value' => $a['id']], ['value' => (string) $owner->uuid]]]])), 200);
        $this->assertSame([$a['id']], array_column($admin['members'], 'value'));
        $this->assertSame('owner', $owner->organizationRole($this->org), 'Owners are never changed through SCIM groups.');

        $this->json($this->scim('patch', 'scim/v2/Groups/admin', $patch([['op' => 'replace', 'path' => 'members', 'value' => [['value' => $b['id']]]]])), 200);
        $this->assertSame('member', $this->userByUuid($a['id'])->organizationRole($this->org));
        $this->assertSame('admin', $this->userByUuid($b['id'])->organizationRole($this->org));

        $this->json($this->scim('patch', 'scim/v2/Groups/admin', $patch([['op' => 'remove', 'path' => 'members[value eq "' . $b['id'] . '"]']])), 200);
        $this->assertSame('member', $this->userByUuid($b['id'])->organizationRole($this->org));

        $this->scimError($this->scim('patch', 'scim/v2/Groups/admin', $patch([['op' => 'add', 'path' => 'members', 'value' => [['value' => $foreign['id']]]]])), 400, 'invalidValue');
        $this->scimError($this->scim('patch', 'scim/v2/Groups/admin', $patch([['op' => 'replace', 'path' => 'displayName', 'value' => 'root']])), 400, 'mutability');
        $this->scimError($this->scim('patch', 'scim/v2/Groups/admin', $patch([['op' => 'add', 'path' => 'owners', 'value' => []]])), 400, 'invalidPath');

        $filtered = $this->json($this->scim('get', 'scim/v2/Groups?filter=' . rawurlencode('displayName eq "Member"')), 200);
        $this->assertSame(['member'], array_column($filtered['Resources'], 'id'));
    }

    public function testRejectedGroupPatchRollsBackEarlierMembershipChanges(): void
    {
        $member = $this->createUser('member@acme.test');

        $this->scimError($this->scim('patch', 'scim/v2/Groups/admin', [
            'schemas'    => [ScimProvisioner::SCHEMA_PATCH],
            'Operations' => [
                ['op' => 'add', 'path' => 'members', 'value' => [['value' => $member['id']]]],
                ['op' => 'replace', 'path' => 'displayName', 'value' => 'root'],
            ],
        ]), 400, 'mutability');

        $this->assertSame('member', $this->userByUuid($member['id'])->organizationRole($this->org));
    }

    public function testDeletedOrganizationsTokensStopWorking(): void
    {
        $this->createUser('a@acme.test');
        $this->orgRepository()->delete($this->org);

        $this->scimError($this->scim('get', 'scim/v2/Users'), 401);
    }
}
