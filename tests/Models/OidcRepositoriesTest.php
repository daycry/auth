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

namespace Tests\Models;

use Config\Database;
use Daycry\Auth\Authentication\Actions\EmailActivator;
use Daycry\Auth\Config\AuthIdentityProvider;
use Daycry\Auth\Database\Migrations\CreateOidcProviderTables;
use Daycry\Auth\Entities\OidcAuthorizationCode;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\OidcRefreshToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Oidc\OidcClaimsResolver;
use Daycry\Auth\Libraries\Oidc\OidcProvider;
use Daycry\Auth\Models\OidcClientRepository;
use Daycry\Auth\Models\OidcConsentRepository;
use Daycry\Auth\Models\OidcTokenRepository;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use InvalidArgumentException;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class OidcRepositoriesTest extends DatabaseTestCase
{
    public function testConfigDefaultsAreSafe(): void
    {
        $config = new AuthIdentityProvider();

        $this->assertFalse($config->enabled);
        $this->assertSame('', $config->issuer);
        $this->assertSame([], $config->signingKeys);
        $this->assertSame(60, $config->authorizationCodeLifetime);
        $this->assertSame(600, $config->accessTokenLifetime);
        $this->assertSame(600, $config->idTokenLifetime);
        $this->assertSame(30 * DAY, $config->refreshTokenLifetime);
        $this->assertTrue($config->requirePkceForConfidentialClients);
        $this->assertTrue($config->consentRequired);
        $this->assertSame(['openid', 'profile', 'email', 'offline_access'], $config->scopesSupported);
    }

    public function testServicesAreBoundToTheirInterfaces(): void
    {
        $this->assertSame(OidcProvider::class, service('oidcProvider')::class);
        $this->assertSame(OidcClaimsResolver::class, service('oidcClaimsResolver')::class);
        $this->assertSame(OidcClientRepository::class, service('oidcClientRepository')::class);
        $this->assertSame(OidcTokenRepository::class, service('oidcTokenRepository')::class);
        $this->assertSame(OidcConsentRepository::class, service('oidcConsentRepository')::class);
        $this->assertSame(service('oidcProvider'), service('oidcProvider'));
    }

    public function testRedirectUriRules(): void
    {
        $repo = service('oidcClientRepository');

        foreach (['https://a.example.com/cb', 'http://localhost:8080/cb', 'http://127.0.0.1/cb', 'com.example.app:/cb'] as $ok) {
            $this->assertSame([$ok], $repo->create('ok', [$ok])['client']->redirectUris());
        }

        $bad      = ['http://a.example.com/cb', 'https://a.example.com/cb#x', 'javascript:alert(1)', 'https://user:pw@a.example.com/', '/relative', 'https://a.example.com/a b'];
        $rejected = [];

        foreach ($bad as $uri) {
            try {
                $repo->create('bad', [$uri]);
            } catch (InvalidArgumentException) {
                $rejected[] = $uri;
            }
        }
        $this->assertSame($bad, $rejected);

        $this->expectException(InvalidArgumentException::class);
        $repo->create('none', []);
    }

    public function testSecretsAreHashedAndComparedSafely(): void
    {
        $repo    = service('oidcClientRepository');
        $created = $repo->create('App', ['https://a.example.com/cb'], [], ['openid', 'profile']);
        $client  = $created['client'];

        $this->assertSame(hash('sha256', (string) $created['secret']), $client->secret_hash);
        $this->assertSame(['openid', 'profile'], $client->allowedScopes());
        $this->assertTrue($repo->verifySecret($client, (string) $created['secret']));
        $this->assertFalse($repo->verifySecret($client, ''));
        $this->assertFalse($repo->verifySecret($client, 'x' . $created['secret']));

        $public = $repo->create('Spa', ['https://a.example.com/cb'], [], ['email'], OidcClient::AUTH_NONE)['client'];
        $this->assertFalse($repo->verifySecret($public, ''));
        $this->assertContains('openid', $public->allowedScopes());
        $this->assertNull($repo->rotateSecret((string) $public->client_id));
    }

    public function testCodesAreHashedAndSingleUse(): void
    {
        $user   = fake(UserModel::class);
        $client = service('oidcClientRepository')->create('App', ['https://a.example.com/cb'])['client'];
        $tokens = service('oidcTokenRepository');
        $raw    = $tokens->createAuthorizationCode((int) $client->id, (int) $user->id, 'https://a.example.com/cb', ['openid'], 'n', null, 123, ['mfa'], 60);

        $row = $this->db->table($this->tables['oidc_authorization_codes'])->get()->getRowArray();
        $this->assertSame(hash('sha256', $raw), $row['code_hash']);
        $this->assertStringNotContainsString($raw, (string) json_encode($row));

        $code = $tokens->findAuthorizationCode($raw);
        $this->assertInstanceOf(OidcAuthorizationCode::class, $code);
        $this->assertSame(['mfa'], $code->amrList());
        $this->assertSame(123, $code->auth_time);
        $this->assertTrue($tokens->markAuthorizationCodeUsed((int) $code->id, null, 'jti-1'));
        $this->assertFalse($tokens->markAuthorizationCodeUsed((int) $code->id, null, 'jti-2'));
        $this->assertSame('jti-1', $tokens->findAuthorizationCode($raw)->access_token_jti);
        $this->assertNull($tokens->findAuthorizationCode('unknown'));
    }

    public function testRefreshTokenRotationNeverOutlivesTheFamily(): void
    {
        $user    = fake(UserModel::class);
        $client  = service('oidcClientRepository')->create('App', ['https://a.example.com/cb'])['client'];
        $tokens  = service('oidcTokenRepository');
        $issued  = $tokens->createRefreshToken((int) $client->id, (int) $user->id, ['openid', 'offline_access'], 100, [], 3600, 10);
        $current = $tokens->findRefreshToken($issued['token']);

        $this->assertSame($issued['family'], $current->family);
        $this->assertLessThanOrEqual($current->family_expires_at->getTimestamp(), $current->expires_at->getTimestamp());
        $this->assertInstanceOf(OidcRefreshToken::class, $current);

        $next = $tokens->rotateRefreshToken($current, 3600);
        $this->assertNotNull($next);
        $this->assertNull($tokens->rotateRefreshToken($current, 3600), 'A token can only be rotated once.');

        $old = $tokens->findRefreshToken($issued['token']);
        $new = $tokens->findRefreshToken($next);
        $this->assertInstanceOf(OidcRefreshToken::class, $old);
        $this->assertTrue($old->isRevoked());
        $this->assertTrue($old->wasRotated());
        $this->assertSame((int) $new->id, $old->replaced_by);
        $this->assertSame($issued['family'], $new->family);
        $this->assertSame(100, $new->auth_time);
        $this->assertSame($current->family_expires_at->getTimestamp(), $new->expires_at->getTimestamp());

        $this->assertSame(1, $tokens->revokeRefreshFamily($issued['family']));
        $this->assertTrue($tokens->findRefreshToken($next)->isRevoked());
    }

    public function testConsentsMergeAndListOnlyActiveClients(): void
    {
        $user     = fake(UserModel::class);
        $repo     = service('oidcClientRepository');
        $a        = $repo->create('Alpha', ['https://a.example.com/cb'])['client'];
        $b        = $repo->create('Beta', ['https://b.example.com/cb'])['client'];
        $consents = service('oidcConsentRepository');

        $consents->grant((int) $user->id, (int) $a->id, ['openid']);
        $consents->grant((int) $user->id, (int) $a->id, ['openid', 'email']);
        $consents->grant((int) $user->id, (int) $b->id, ['openid']);
        $this->assertSame(['openid', 'email'], $consents->findActive((int) $user->id, (int) $a->id)->scopeList());
        $this->assertSame(1, $this->db->table($this->tables['oidc_consents'])->where('oidc_client_id', $a->id)->countAllResults());

        $repo->revoke((string) $b->client_id);
        $listed = $consents->activeForUser((int) $user->id);
        $this->assertCount(1, $listed);
        $this->assertSame('Alpha', $listed[0]->client_name);
        $this->assertSame($a->client_id, $listed[0]->client_id);

        $this->assertTrue($consents->revoke((int) $user->id, (int) $a->id));
        $this->assertFalse($consents->revoke((int) $user->id, (int) $a->id));
        $this->assertSame([], $consents->activeForUser((int) $user->id));
    }

    public function testPurgeKeepsRotatedTokensUntilTheirFamilyExpires(): void
    {
        $user   = fake(UserModel::class);
        $client = service('oidcClientRepository')->create('App', ['https://a.example.com/cb'])['client'];
        $tokens = service('oidcTokenRepository');
        $tokens->createAuthorizationCode((int) $client->id, (int) $user->id, 'https://a.example.com/cb', ['openid'], null, null, null, [], 60);
        $tokens->createRefreshToken((int) $client->id, (int) $user->id, ['openid'], null, [], 3600, 7200);
        $this->db->table($this->tables['oidc_authorization_codes'])->update(['expires_at' => '2000-01-01 00:00:00']);

        $this->assertSame(1, $tokens->purgeExpired());
        $this->db->table($this->tables['oidc_refresh_tokens'])->update(['family_expires_at' => '2000-01-01 00:00:00']);
        $this->assertSame(1, $tokens->purgeExpired());
    }

    public function testClaimsResolverReportsVerificationOnlyWhenProven(): void
    {
        setting('AuthIdentityProvider.scopeClaims', ['email' => ['email', 'email_verified', 'sub', 'iss'], 'profile' => ['preferred_username', 'name', 'unknown']]);
        $user = fake(UserModel::class, ['username' => 'claimer']);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => 'claimer@example.com', 'password' => 'Secret-Pass-123']);
        $user   = model(UserModel::class)->findById($user->id);
        $client = service('oidcClientRepository')->create('App', ['https://a.example.com/cb'])['client'];
        $this->assertInstanceOf(User::class, $user);

        $claims = service('oidcClaimsResolver')->resolve($user, ['openid', 'email', 'profile'], $client);
        $this->assertSame(['email' => 'claimer@example.com', 'email_verified' => false, 'preferred_username' => 'claimer'], $claims);
        $this->assertNotContains('iss', service('oidcClaimsResolver')->supportedClaims());

        // With e-mail activation, an activated account has a verified address.
        $this->injectMockAttributes(['actions' => ['register' => EmailActivator::class, 'login' => null]]);
        $this->assertTrue(service('oidcClaimsResolver')->resolve($user, ['email'], $client)['email_verified']);
        $user->active = false;
        $this->assertFalse(service('oidcClaimsResolver')->resolve($user, ['email'], $client)['email_verified']);
        $this->assertSame([], service('oidcClaimsResolver')->resolve($user, ['openid'], $client));
    }

    public function testMigrationReversesCleanly(): void
    {
        if (! class_exists(CreateOidcProviderTables::class, false)) {
            require_once dirname(__DIR__, 2) . '/src/Database/Migrations/2026-11-18-140000_create_oidc_provider_tables.php';
        }

        $class = new CreateOidcProviderTables(Database::forge($this->DBGroup));
        $class->down();

        foreach (['oidc_clients', 'oidc_authorization_codes', 'oidc_refresh_tokens', 'oidc_consents'] as $table) {
            $this->assertFalse($this->db->tableExists($this->db->prefixTable($this->tables[$table]), false));
        }
        $class->up();

        foreach (['oidc_clients', 'oidc_authorization_codes', 'oidc_refresh_tokens', 'oidc_consents'] as $table) {
            $this->assertTrue($this->db->tableExists($this->db->prefixTable($this->tables[$table]), false));
        }
    }
}
