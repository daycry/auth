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

namespace Tests\Controllers\Oidc;

use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Models\OidcAuthorizationCodeModel;
use Daycry\Auth\Models\UserModel;
use Tests\Support\Oidc\OidcFeatureTestCase;

/**
 * Token, userinfo and revocation endpoints of the OpenID Connect provider.
 *
 * @internal
 */
final class OidcTokenFlowTest extends OidcFeatureTestCase
{
    public function testFullHappyPathWithConsentPkceAndNonce(): void
    {
        $user                   = $this->userWithPassword('alice@example.com');
        $client                 = $this->oidcClient();
        [$verifier, $challenge] = $this->pkce();

        $this->signedInAs($user);
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge));
        $result->assertStatus(200);
        $result->assertSee('Relying Party');
        $this->assertStringContainsString('no-store', $result->response()->getHeaderLine('Cache-Control'));

        $requestId = array_key_first($_SESSION['oidc_authorization_requests']);
        $this->withSession();
        $result = $this->post('oauth2/authorize/consent', ['request_id' => $requestId, 'decision' => 'allow']);
        $result->assertRedirect();

        $location = $result->getRedirectUrl();
        $this->assertStringStartsWith(self::OIDC_REDIRECT . '?', $location);
        $query = $this->redirectQuery($location);
        $this->assertSame('state-123', $query['state']);
        $this->assertSame(self::OIDC_ISSUER, $query['iss']);
        $this->assertArrayHasKey('code', $query);

        $tokens = $this->exchange($client, $query['code'], $verifier);
        $this->assertSame('Bearer', $tokens['token_type']);
        $this->assertSame(600, $tokens['expires_in']);
        $this->assertSame('openid profile email offline_access', $tokens['scope']);
        $this->assertArrayHasKey('refresh_token', $tokens);

        $id = $this->verifyWithJwks($tokens['id_token']);
        $this->assertSame('rsa-1', $id['header']['kid']);
        $this->assertSame(self::OIDC_ISSUER, $id['payload']['iss']);
        $this->assertSame($client['client']->client_id, $id['payload']['aud']);
        $this->assertSame($user->uuid, $id['payload']['sub']);
        $this->assertSame('nonce-456', $id['payload']['nonce']);
        $this->assertSame('alice@example.com', $id['payload']['email']);
        $this->assertFalse($id['payload']['email_verified']);
        $this->assertSame($user->username, $id['payload']['preferred_username']);
        $this->assertIsInt($id['payload']['auth_time']);
        $this->assertSame(Base64Url::encode(substr(hash('sha256', $tokens['access_token'], true), 0, 16)), $id['payload']['at_hash']);

        $at = $this->verifyWithJwks($tokens['access_token']);
        $this->assertSame('at+jwt', $at['header']['typ']);
        $this->assertSame(self::OIDC_ISSUER, $at['payload']['aud']);
        $this->assertSame($client['client']->client_id, $at['payload']['client_id']);
        $this->assertSame($user->uuid, $at['payload']['sub']);
        $this->assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $at['payload']['jti']);

        $info = $this->userinfo($tokens['access_token']);
        $info->assertStatus(200);
        $claims = json_decode($info->getJSON(), true);
        $this->assertSame($user->uuid, $claims['sub']);
        $this->assertSame('alice@example.com', $claims['email']);
        $this->assertSame('sub', array_key_first($claims));

        // The consent is remembered: a second authorization skips the screen.
        $this->signedInAs($user);
        $again = $this->authorize($this->authorizeParams($client['client'], $challenge));
        $again->assertRedirect();
        $this->assertArrayHasKey('code', $this->redirectQuery($again->getRedirectUrl()));
    }

    public function testEcKeyAndRotationKeyArePublishedAndVerify(): void
    {
        $this->enableOidc(['signingKeys' => [
            ['kid' => 'ec-2', 'alg' => 'ES256', 'privateKey' => self::oidcPrivateKey('prime256v1')],
            ['kid' => 'rsa-1', 'alg' => 'RS256', 'privateKey' => self::oidcPrivateKey()],
        ]]);
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        $id = $this->verifyWithJwks($tokens['id_token']);
        $this->assertSame('ec-2', $id['header']['kid']);
        $this->assertSame('ES256', $id['header']['alg']);

        $jwks = json_decode((string) $this->get('oauth2/jwks')->response()->getBody(), true);
        $this->assertSame(['ec-2', 'rsa-1'], array_column($jwks['keys'], 'kid'));

        foreach ($jwks['keys'] as $key) {
            foreach (['d', 'p', 'q', 'dp', 'dq', 'qi'] as $private) {
                $this->assertArrayNotHasKey($private, $key);
            }
        }
    }

    public function testCodeReplayIsRejectedAndRevokesIssuedTokens(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        $replay = $this->tokenRequest($client, [
            'grant_type'    => 'authorization_code',
            'code'          => $grant['code'],
            'redirect_uri'  => self::OIDC_REDIRECT,
            'code_verifier' => $grant['verifier'],
        ]);
        $replay->assertStatus(400);
        $replay->assertJSONFragment(['error' => 'invalid_grant']);

        $this->refresh($client, $tokens['refresh_token'])->assertStatus(400);
        $this->userinfo($tokens['access_token'])->assertStatus(401);
    }

    public function testCodeExchangeChecks(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $other  = $this->oidcClient();

        $grant = $this->codeFor($user, $client);
        $bad   = $this->tokenRequest($client, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT, 'code_verifier' => $this->pkce()[0]]);
        $bad->assertStatus(400);
        $bad->assertJSONFragment(['error' => 'invalid_grant']);

        $grant = $this->codeFor($user, $client);
        $this->tokenRequest($client, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT . '/x', 'code_verifier' => $grant['verifier']])
            ->assertJSONFragment(['error' => 'invalid_grant']);

        $grant = $this->codeFor($user, $client);
        $this->tokenRequest($client, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT])
            ->assertJSONFragment(['error' => 'invalid_grant']);

        // A code issued to one client cannot be redeemed by another.
        $grant = $this->codeFor($user, $client);
        $this->tokenRequest($other, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT, 'code_verifier' => $grant['verifier']])
            ->assertJSONFragment(['error' => 'invalid_grant']);
        // ...and was not burnt by that attempt.
        $this->exchange($client, $grant['code'], $grant['verifier']);

        // Expired code.
        $grant = $this->codeFor($user, $client);
        model(OidcAuthorizationCodeModel::class)->builder()->update(['expires_at' => '2000-01-01 00:00:00']);
        $this->tokenRequest($client, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT, 'code_verifier' => $grant['verifier']])
            ->assertJSONFragment(['error' => 'invalid_grant']);

        // A user banned after the authorization gets nothing.
        $grant = $this->codeFor($user, $client);
        $user->ban();
        $this->tokenRequest($client, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT, 'code_verifier' => $grant['verifier']])
            ->assertJSONFragment(['error' => 'invalid_grant']);
    }

    public function testRefreshRotationAndReuseDetectionRevokesTheFamily(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $first  = $this->exchange($client, $grant['code'], $grant['verifier']);

        $rotated = $this->refresh($client, $first['refresh_token']);
        $rotated->assertStatus(200);
        $second = json_decode($rotated->getJSON(), true);
        $this->assertNotSame($first['refresh_token'], $second['refresh_token']);
        $this->assertArrayHasKey('id_token', $second);
        $this->assertArrayNotHasKey('nonce', $this->verifyWithJwks($second['id_token'])['payload']);

        // Narrowing is allowed, widening is not.
        $narrow = $this->refresh($client, $second['refresh_token'], ['scope' => 'openid']);
        $narrow->assertStatus(200);
        $third = json_decode($narrow->getJSON(), true);
        $this->assertSame('openid', $third['scope']);
        $this->refresh($client, $third['refresh_token'], ['scope' => 'openid admin'])->assertJSONFragment(['error' => 'invalid_scope']);

        // Reuse of a rotated token kills the whole family, including the newest token.
        $this->refresh($client, $first['refresh_token'])->assertJSONFragment(['error' => 'invalid_grant']);
        $this->refresh($client, $third['refresh_token'])->assertJSONFragment(['error' => 'invalid_grant']);
    }

    public function testRefreshTokenIsBoundToItsClientAndNotIssuedWithoutOfflineAccess(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $other  = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        $this->refresh($other, $tokens['refresh_token'])->assertJSONFragment(['error' => 'invalid_grant']);
        $this->refresh($client, $tokens['refresh_token'])->assertStatus(200);

        $grant  = $this->codeFor($user, $client, ['scope' => 'openid email']);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);
        $this->assertArrayNotHasKey('refresh_token', $tokens);
    }

    public function testRevokingIssuedTokensAlsoRevokesProviderRefreshTokens(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        // Called on ban and password change ("log out everywhere").
        $user->revokeIssuedTokens();

        $this->refresh($client, $tokens['refresh_token'])->assertJSONFragment(['error' => 'invalid_grant']);
    }

    public function testClientAuthenticationFailures(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $params = ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT, 'code_verifier' => $grant['verifier']];
        $id     = (string) $client['client']->client_id;

        $wrong = $this->tokenRequest($client, $params, $this->basicAuth($id, 'not-the-secret'));
        $wrong->assertStatus(401);
        $wrong->assertJSONFragment(['error' => 'invalid_client']);
        $this->assertStringContainsString('Basic', $wrong->response()->getHeaderLine('WWW-Authenticate'));

        $this->tokenRequest($client, $params, $this->basicAuth('unknown-client', (string) $client['secret']))->assertStatus(401);
        $this->tokenRequest($client, $params, 'Basic !!!')->assertStatus(401);

        // Registered for client_secret_basic: the post method is refused.
        $this->withHeaders([]);
        $this->tokenRequest(['client' => $client['client'], 'secret' => null], $params + ['client_id' => $id, 'client_secret' => (string) $client['secret']])->assertStatus(401);

        // Two authentication methods at once.
        $this->tokenRequest($client, $params + ['client_secret' => (string) $client['secret']])->assertJSONFragment(['error' => 'invalid_request']);

        // None of the failures consumed the code.
        $this->exchange($client, $grant['code'], $grant['verifier']);

        // A revoked client is refused.
        service('oidcClientRepository')->revoke($id);
        $this->tokenRequest($client, $params)->assertStatus(401);
    }

    public function testPublicAndPostClients(): void
    {
        $user   = $this->userWithPassword();
        $public = $this->oidcClient(OidcClient::AUTH_NONE);
        $this->assertNull($public['secret']);
        $grant = $this->codeFor($user, $public);
        $id    = (string) $public['client']->client_id;

        $this->tokenRequest($public, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT, 'code_verifier' => $grant['verifier'], 'client_id' => $id, 'client_secret' => 'guess'])
            ->assertStatus(401);
        $ok = $this->tokenRequest($public, ['grant_type' => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT, 'code_verifier' => $grant['verifier'], 'client_id' => $id]);
        $ok->assertStatus(200);

        $post  = $this->oidcClient(OidcClient::AUTH_POST);
        $grant = $this->codeFor($user, $post);
        $this->tokenRequest(['client' => $post['client'], 'secret' => null], [
            'grant_type'    => 'authorization_code', 'code' => $grant['code'], 'redirect_uri' => self::OIDC_REDIRECT,
            'code_verifier' => $grant['verifier'], 'client_id' => (string) $post['client']->client_id, 'client_secret' => (string) $post['secret'],
        ])->assertStatus(200);
    }

    public function testUnsupportedGrantAndMissingParameters(): void
    {
        $client = $this->oidcClient();

        $this->tokenRequest($client, ['grant_type' => 'password', 'username' => 'a', 'password' => 'b'])->assertJSONFragment(['error' => 'unsupported_grant_type']);
        $this->tokenRequest($client, [])->assertJSONFragment(['error' => 'invalid_request']);
        $this->tokenRequest($client, ['grant_type' => 'authorization_code'])->assertJSONFragment(['error' => 'invalid_request']);
        $result = $this->tokenRequest($client, ['grant_type' => 'refresh_token', 'refresh_token' => 'nope']);
        $result->assertJSONFragment(['error' => 'invalid_grant']);
        $this->assertStringContainsString('no-store', $result->response()->getHeaderLine('Cache-Control'));
    }

    public function testUserinfoScopeFilteringAndTokenChecks(): void
    {
        $user   = $this->userWithPassword('scoped@example.com');
        $client = $this->oidcClient();

        $grant  = $this->codeFor($user, $client, ['scope' => 'openid']);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);
        $claims = json_decode($this->userinfo($tokens['access_token'])->getJSON(), true);
        $this->assertSame(['sub' => $user->uuid], $claims);
        $this->assertArrayNotHasKey('email', $this->verifyWithJwks($tokens['id_token'])['payload']);

        // The ID token is not an access token.
        $this->userinfo($tokens['id_token'])->assertStatus(401);

        // Missing or tampered tokens.
        $this->withHeaders([]);
        $missing = $this->get('oauth2/userinfo');
        $missing->assertStatus(401);
        $this->assertSame('Bearer', $missing->response()->getHeaderLine('WWW-Authenticate'));
        [$h, $p, $s] = explode('.', $tokens['access_token']);
        $forged      = $h . '.' . Base64Url::encode((string) json_encode(['sub' => 'x'] + json_decode(Base64Url::decode($p), true))) . '.' . $s;
        $this->userinfo($forged)->assertStatus(401);

        // Banned users and revoked consent invalidate outstanding tokens.
        $grant  = $this->codeFor($user, $client, ['scope' => 'openid email']);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);
        $this->assertSame('scoped@example.com', json_decode($this->userinfo($tokens['access_token'])->getJSON(), true)['email']);
        service('oidcConsentRepository')->revoke((int) $user->id, (int) $client['client']->id);
        $this->userinfo($tokens['access_token'])->assertStatus(401);

        $grant  = $this->codeFor($user, $client, ['scope' => 'openid']);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);
        model(UserModel::class)->findById($user->id)->ban();
        $this->userinfo($tokens['access_token'])->assertStatus(401);
    }

    public function testUserinfoAcceptsPostBodyToken(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        $this->withHeaders([]);
        $this->withSession([]);
        $this->post('oauth2/userinfo', ['access_token' => $tokens['access_token']])->assertStatus(200);
    }

    public function testRevocationOfRefreshAndAccessTokens(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $other  = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        // Another client cannot revoke these tokens (but still gets 200).
        $this->withHeaders(['Authorization' => $this->basicAuth((string) $other['client']->client_id, (string) $other['secret'])]);
        $this->post('oauth2/revoke', ['token' => $tokens['refresh_token']])->assertStatus(200);
        $this->post('oauth2/revoke', ['token' => $tokens['access_token']])->assertStatus(200);
        $this->userinfo($tokens['access_token'])->assertStatus(200);

        $auth = ['Authorization' => $this->basicAuth((string) $client['client']->client_id, (string) $client['secret'])];
        $this->withHeaders($auth);
        $this->post('oauth2/revoke', ['token' => $tokens['access_token'], 'token_type_hint' => 'access_token'])->assertStatus(200);
        $this->userinfo($tokens['access_token'])->assertStatus(401);

        $this->withHeaders($auth);
        $this->post('oauth2/revoke', ['token' => $tokens['refresh_token']])->assertStatus(200);
        $this->refresh($client, $tokens['refresh_token'])->assertJSONFragment(['error' => 'invalid_grant']);

        // Unknown tokens are accepted silently; client authentication is required.
        $this->withHeaders($auth);
        $this->post('oauth2/revoke', ['token' => 'unknown'])->assertStatus(200);
        $this->withHeaders([]);
        $this->post('oauth2/revoke', ['token' => 'unknown'])->assertStatus(401);
    }
}
