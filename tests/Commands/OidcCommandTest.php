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

use Daycry\Auth\Commands\OidcCommand;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Libraries\Jose\Jwk;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class OidcCommandTest extends DatabaseTestCase
{
    private ?MockInputOutput $io = null;

    protected function setUp(): void
    {
        parent::setUp();

        $this->io = new MockInputOutput();
        OidcCommand::setInputOutput($this->io);
    }

    protected function tearDown(): void
    {
        parent::tearDown();

        OidcCommand::resetInputOutput();
    }

    private function cliOutput(): string
    {
        return $this->io->getOutputs();
    }

    public function testCreateConfidentialClientPrintsTheSecretOnce(): void
    {
        command('auth:oidc client:create --name "Billing App" --redirect-uris https://billing.example.com/cb,https://billing.example.com/cb2 --post-logout-uris https://billing.example.com/bye --scopes "openid email"');

        $this->assertMatchesRegularExpression('/client_id:\s+([a-f0-9]{32})/', $this->cliOutput());
        preg_match('/client_id:\s+([a-f0-9]{32})/', $this->cliOutput(), $id);
        preg_match('/client_secret: (\S+)/', $this->cliOutput(), $secret);

        $client = service('oidcClientRepository')->findByClientId($id[1]);
        $this->assertInstanceOf(OidcClient::class, $client);
        $this->assertSame(['https://billing.example.com/cb', 'https://billing.example.com/cb2'], $client->redirectUris());
        $this->assertSame(['https://billing.example.com/bye'], $client->postLogoutRedirectUris());
        $this->assertSame(['openid', 'email'], $client->allowedScopes());
        $this->assertSame(OidcClient::AUTH_BASIC, $client->token_endpoint_auth_method);
        $this->assertFalse($client->isFirstParty());
        $this->assertNotSame($secret[1], $client->secret_hash);
        $this->assertTrue(service('oidcClientRepository')->verifySecret($client, $secret[1]));

        $offset = strlen($this->cliOutput());
        command('auth:oidc client:list');
        $listing = substr($this->cliOutput(), $offset);
        $this->assertStringContainsString($id[1], $listing);
        $this->assertStringContainsString('Billing App', $listing);
        $this->assertStringNotContainsString($secret[1], $listing);
    }

    public function testCreatePublicFirstPartyClient(): void
    {
        command('auth:oidc client:create --name Mobile --redirect-uris com.example.app:/oauth2redirect --auth-method none --first-party');

        $this->assertStringNotContainsString('client_secret', $this->cliOutput());
        $client = service('oidcClientRepository')->all()[0];
        $this->assertTrue($client->isPublic());
        $this->assertTrue($client->isFirstParty());
        $this->assertNull($client->secret_hash);
    }

    public function testCreateValidatesInput(): void
    {
        command('auth:oidc client:create --name Bad --redirect-uris http://bad.example.com/cb');
        $this->assertStringContainsString('https', $this->cliOutput());
        command('auth:oidc client:create --name Bad --redirect-uris https://bad.example.com/cb#frag');
        command('auth:oidc client:create --redirect-uris https://ok.example.com/cb');
        $this->assertStringContainsString('Specify --name', $this->cliOutput());
        command('auth:oidc client:create --name Bad --redirect-uris https://ok.example.com/cb --auth-method private_key_jwt');
        $this->assertSame([], service('oidcClientRepository')->all());

        command('auth:oidc nope');
        $this->assertStringContainsString('Unsupported action', $this->cliOutput());
    }

    public function testRevokeAndRotateSecret(): void
    {
        $created = service('oidcClientRepository')->create('App', ['https://app.example.com/cb']);
        $client  = $created['client'];
        $user    = fake(UserModel::class);
        $token   = service('oidcTokenRepository')->createRefreshToken((int) $client->id, (int) $user->id, ['openid', 'offline_access'], null, [], 3600, 7200);

        command('auth:oidc client:rotate-secret ' . $client->client_id);
        preg_match('/New client_secret: (\S+)/', $this->cliOutput(), $secret);
        $fresh = service('oidcClientRepository')->findByClientId((string) $client->client_id);
        $this->assertInstanceOf(OidcClient::class, $fresh);
        $this->assertTrue(service('oidcClientRepository')->verifySecret($fresh, $secret[1]));
        $this->assertFalse(service('oidcClientRepository')->verifySecret($fresh, (string) $created['secret']));

        command('auth:oidc client:revoke ' . $client->client_id);
        $this->assertStringContainsString('revoked (1 refresh tokens revoked)', $this->cliOutput());
        $this->assertTrue(service('oidcClientRepository')->findByClientId((string) $client->client_id)->isRevoked());
        $this->assertTrue(service('oidcTokenRepository')->findRefreshToken($token['token'])->isRevoked());

        command('auth:oidc client:revoke ' . $client->client_id);
        $this->assertStringContainsString('already revoked', $this->cliOutput());
        command('auth:oidc client:rotate-secret ' . $client->client_id);
        $this->assertStringContainsString('Client not found, revoked or public', $this->cliOutput());
        command('auth:oidc client:revoke');
        $this->assertStringContainsString('Specify the client id', $this->cliOutput());
    }

    public function testKeysGenerateWritesAPrivateKeyWithoutPrintingIt(): void
    {
        // command() strips backslashes, so use forward slashes on Windows too.
        $dir = str_replace(DIRECTORY_SEPARATOR, '/', sys_get_temp_dir()) . '/oidc-' . bin2hex(random_bytes(4));
        mkdir($dir);
        $path = $dir . '/signing.pem';

        try {
            command('auth:oidc keys:generate ' . $path . ' --alg ES256');
            $pem = (string) file_get_contents($path);
            $this->assertStringContainsString('PRIVATE KEY', $pem);
            $this->assertStringNotContainsString('PRIVATE KEY', $this->cliOutput());
            $this->assertStringNotContainsString(trim(explode("\n", $pem)[1]), $this->cliOutput());
            $jwk = Jwk::fromPem($pem);
            $this->assertSame('P-256', $jwk['crv']);
            $this->assertStringContainsString("'kid' => '" . Jwk::thumbprint($jwk) . "'", $this->cliOutput());

            command('auth:oidc keys:generate ' . $path);
            $this->assertStringContainsString('Refusing to overwrite', $this->cliOutput());
            command('auth:oidc keys:generate ' . $dir . '/x.pem --alg HS256');
            $this->assertStringContainsString('--alg must be RS256 or ES256', $this->cliOutput());
            $this->assertFileDoesNotExist($dir . '/x.pem');
        } finally {
            @unlink($path);
            @rmdir($dir);
        }
    }
}
