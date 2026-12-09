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

use Daycry\Auth\Commands\SsoCommand;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\Sso\FakeOidcProvider;
use Tests\Support\Sso\SamlTestIdp;
use Tests\Support\Sso\SsoTestCase;

/**
 * Connection storage, validation and the `auth:sso` command.
 *
 * @internal
 */
final class SsoConnectionRepositoryTest extends SsoTestCase
{
    protected function tearDown(): void
    {
        SsoCommand::resetInputOutput();
        parent::tearDown();
    }

    private function refused(callable $callable, string $contains): void
    {
        try {
            $callable();
            $this->fail('Expected an SsoException');
        } catch (SsoException $e) {
            $this->assertStringContainsString($contains, $e->getMessage());
        }
    }

    public function testSettingsAreEncryptedAtRestAndDecryptable(): void
    {
        $connection = $this->connection('oidc', FakeOidcProvider::connectionConfig(['client_secret' => 'top-secret-value']));

        $this->dontSeeInDatabase($this->tables['sso_connections'], ['config' => 'top-secret-value']);
        $row = $this->db->table($this->tables['sso_connections'])->where('id', $connection->id)->get()->getRowArray();
        $this->assertStringNotContainsString('top-secret-value', (string) $row['config']);
        $this->assertStringNotContainsString('client_secret', (string) $row['config']);

        $config = service('ssoConnectionRepository')->config($connection);
        $this->assertSame('top-secret-value', $config['client_secret']);
        $this->assertSame(['openid', 'email', 'profile'], $config['scopes']);
        $this->assertArrayNotHasKey('config', $connection->toPublicArray());
    }

    public function testDomainsAreUniqueAcrossConnections(): void
    {
        $this->connection('oidc', FakeOidcProvider::connectionConfig(), [], ['acme.test', 'acme.io']);
        $other = $this->orgRepository()->create(['name' => 'Other']);

        $this->refused(static fn () => service('ssoConnectionRepository')->create($other->id, 'oidc', 'Dup', ['ACME.io'], FakeOidcProvider::connectionConfig()), 'already used');

        $mine = service('ssoConnectionRepository')->create($other->id, 'oidc', 'Mine', ['other.test'], FakeOidcProvider::connectionConfig());
        $this->refused(static fn () => service('ssoConnectionRepository')->update($mine, ['domains' => ['acme.test']]), 'already used');
        $this->assertSame($mine->id, service('ssoConnectionRepository')->findByDomain('other.test')?->id);

        // Changing a connection's own domains frees the old ones.
        $updated = service('ssoConnectionRepository')->update($mine, ['domains' => ['new.test']]);
        $this->assertSame(['new.test'], $updated->domainList());
        $this->assertNull(service('ssoConnectionRepository')->findByDomain('other.test'));
    }

    public function testSettingsValidation(): void
    {
        $repo = service('ssoConnectionRepository');
        $id   = $this->org->id;

        $this->refused(static fn () => $repo->create($id, 'ldap', 'X', ['a.test'], []), 'protocol');
        $this->refused(static fn () => $repo->create($id, 'oidc', 'X', ['a.test'], FakeOidcProvider::connectionConfig(['issuer' => 'http://insecure.test'])), 'https');
        $this->refused(static fn () => $repo->create($id, 'oidc', 'X', ['a.test'], FakeOidcProvider::connectionConfig(['algorithms' => ['HS256']])), 'algorithms');
        $this->refused(static fn () => $repo->create($id, 'oidc', 'X', ['a.test'], FakeOidcProvider::connectionConfig(['scopes' => ['email']])), 'openid');
        $this->refused(static fn () => $repo->create($id, 'oidc', 'X', ['a.test'], FakeOidcProvider::connectionConfig(['role_mapping' => ['Admins' => 'owner']])), 'owner');
        $this->refused(static fn () => $repo->create($id, 'oidc', 'X', ['not a domain'], FakeOidcProvider::connectionConfig()), 'domain');
        $this->refused(static fn () => $repo->create($id, 'oidc', 'X', [], FakeOidcProvider::connectionConfig()), 'domains');
        $this->refused(static fn () => $repo->create($id, 'saml', 'X', ['a.test'], SamlTestIdp::connectionConfig(['idp_x509cert' => 'garbage'])), 'X.509');
        $this->refused(static fn () => $repo->create($id, 'saml', 'X', ['a.test'], ['idp_entity_id' => 'x', 'idp_sso_url' => 'https://idp.test/sso']), 'signed assertions');
        $this->refused(static fn () => $repo->create($id, 'oidc', 'X', ['a.test'], FakeOidcProvider::connectionConfig(), ['default_role' => 'owner']), 'default_role');
    }

    public function testReplayCacheAcceptsAnIdentifierOnce(): void
    {
        $connection = $this->connection('oidc', FakeOidcProvider::connectionConfig());
        $repo       = service('ssoConnectionRepository');

        $this->assertTrue($repo->consume($connection, 'saml:_abc', time() + 60));
        $this->assertFalse($repo->consume($connection, 'saml:_abc', time() + 60));
        $this->assertTrue($repo->consume($connection, 'saml:_def', time() - 7200));
        $this->assertGreaterThanOrEqual(0, $repo->purgeReplayCache());
    }

    public function testDeletedOrganizationsHideTheirConnections(): void
    {
        $connection = $this->connection('oidc', FakeOidcProvider::connectionConfig());
        $this->orgRepository()->delete($this->org);

        $this->assertNull(service('ssoConnectionRepository')->findByUuid((string) $connection->uuid));
        $this->assertNull(service('ssoConnectionRepository')->findByDomain('acme.test'));
    }

    public function testCommandCreatesListsUpdatesAndDeletes(): void
    {
        $io = new MockInputOutput();
        SsoCommand::setInputOutput($io);
        $file = str_replace(DIRECTORY_SEPARATOR, '/', (string) tempnam(sys_get_temp_dir(), 'sso'));
        file_put_contents($file, json_encode(FakeOidcProvider::connectionConfig()));

        command('auth:sso create acme --protocol oidc --name Okta --domains acme.test,acme.io --config ' . $file . ' --enabled --jit --enforce');
        unlink($file);
        $this->assertStringContainsString('SSO connection created', $io->getOutputs());
        $this->assertStringContainsString('Redirect URI:', $io->getOutputs());

        $connection = service('ssoConnectionRepository')->findByDomain('acme.io');
        $this->assertInstanceOf(SsoConnection::class, $connection);
        $this->assertTrue($connection->enabled);
        $this->assertTrue($connection->jit_provisioning);
        $this->assertTrue($connection->enforce);

        command('auth:sso set ' . $connection->uuid . ' --enforce off --domains acme.test');
        $connection = service('ssoConnectionRepository')->findByUuid((string) $connection->uuid);
        $this->assertFalse($connection->enforce);
        $this->assertInstanceOf(SsoConnection::class, $connection);
        $this->assertSame(['acme.test'], $connection->domainList());

        command('auth:sso set ' . $connection->uuid . ' --enforce maybe');
        $this->assertStringContainsString('expects on or off', $io->getOutputs());

        command('auth:sso create acme --protocol oidc --name Bad --domains b.test --config /does/not/exist.json');
        $this->assertStringContainsString('--config must point to a readable JSON file', $io->getOutputs());

        command('auth:sso delete ' . $connection->uuid);
        $this->assertNull(service('ssoConnectionRepository')->findByUuid((string) $connection->uuid));
    }
}
