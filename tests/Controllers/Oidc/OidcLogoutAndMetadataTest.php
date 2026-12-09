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

use Config\Services;
use Daycry\Auth\Controllers\OidcController;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Jose\Jws;
use Tests\Support\Oidc\OidcFeatureTestCase;

/**
 * Discovery, JWKS, RP-initiated logout and connected apps.
 *
 * @internal
 */
final class OidcLogoutAndMetadataTest extends OidcFeatureTestCase
{
    public function testDiscoveryDocument(): void
    {
        $result = $this->get('.well-known/openid-configuration');
        $result->assertStatus(200);
        $doc = json_decode($result->getJSON(), true);

        $this->assertSame(self::OIDC_ISSUER, $doc['issuer']);
        $this->assertSame(['code'], $doc['response_types_supported']);
        $this->assertSame(['S256'], $doc['code_challenge_methods_supported']);
        $this->assertSame(['RS256'], $doc['id_token_signing_alg_values_supported']);
        $this->assertSame(['authorization_code', 'refresh_token'], $doc['grant_types_supported']);
        $this->assertTrue($doc['authorization_response_iss_parameter_supported']);
        $this->assertContains('email_verified', $doc['claims_supported']);

        foreach (['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri', 'revocation_endpoint', 'end_session_endpoint'] as $endpoint) {
            $this->assertStringStartsWith('http', $doc[$endpoint]);
        }
        $this->assertStringContainsString('max-age=3600', $result->response()->getHeaderLine('Cache-Control'));
    }

    public function testMisconfiguredProviderFailsClosed(): void
    {
        foreach ([['issuer' => 'http://idp.example.com'], ['issuer' => 'https://idp.example.com/'], ['signingKeys' => []], ['signingKeys' => [['kid' => 'k', 'alg' => 'HS256', 'privateKey' => 'x']]], ['signingKeys' => [['kid' => 'k', 'alg' => 'RS256', 'privateKey' => '/no/such/file.pem']]]] as $broken) {
            $this->enableOidc($broken);
            $result = $this->get('.well-known/openid-configuration');
            $result->assertStatus(500);
            $result->assertJSONFragment(['error' => 'server_error']);
        }

        $client = $this->oidcClient();
        $this->enableOidc(['signingKeys' => []]);
        [, $challenge] = $this->pkce();
        $result        = $this->authorize($this->authorizeParams($client['client'], $challenge));
        $result->assertStatus(500);
        $this->assertFalse($result->isRedirect());
    }

    public function testDisabledProviderHasNoRoutesAndAnswers404(): void
    {
        $this->enableOidc(['enabled' => false]);
        $routes = Services::routes(false);
        auth()->routes($routes);
        $this->assertFalse($routes->reverseRoute('oidc-token'));
        $this->assertFalse($routes->reverseRoute('oidc-discovery'));

        // Even if an application routes to the controller itself.
        $this->withRoutes([
            ['GET', '.well-known/openid-configuration', '\Daycry\Auth\Controllers\OidcController::discovery'],
            ['POST', 'oauth2/token', '\Daycry\Auth\Controllers\OidcController::token'],
            ['GET', 'oauth2/authorize', '\Daycry\Auth\Controllers\OidcController::authorize'],
            ['GET', 'account/security/apps', '\Daycry\Auth\Controllers\OidcAppsController::index'],
        ]);
        $this->get('.well-known/openid-configuration')->assertStatus(404);
        $this->post('oauth2/token', ['grant_type' => 'authorization_code'])->assertStatus(404);
        $this->get('oauth2/authorize')->assertStatus(404);
        $this->signedInAs($this->userWithPassword());
        $this->get('account/security/apps')->assertStatus(404);
    }

    /**
     * @return array{client: array{client: OidcClient, secret: string|null}, tokens: array<string, mixed>, user: User}
     */
    private function signedInWithIdToken(): array
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        $this->signedInAs($user);

        return ['client' => $client, 'tokens' => $tokens, 'user' => $user];
    }

    public function testLogoutWithMatchingHintSignsOutAndRedirectsWithState(): void
    {
        $ctx = $this->signedInWithIdToken();
        $this->withHeaders([]);
        $this->withSession();
        $result = $this->get('oauth2/logout', [
            'id_token_hint'            => $ctx['tokens']['id_token'],
            'post_logout_redirect_uri' => self::OIDC_LOGOUT,
            'state'                    => 'bye-1',
        ]);
        $result->assertRedirect();
        $this->assertSame(self::OIDC_LOGOUT . '?state=bye-1', $result->getRedirectUrl());
        $this->assertFalse(auth('session')->loggedIn());
    }

    public function testLogoutAcceptsAnExpiredButValidHint(): void
    {
        $this->enableOidc(['idTokenLifetime' => 1]);
        $ctx     = $this->signedInWithIdToken();
        $payload = Jws::decode($ctx['tokens']['id_token'])['payload'];
        $this->assertSame($payload['iat'] + 1, $payload['exp']);
        $expired = Jws::sign(['exp' => time() - 3600] + $payload, self::oidcPrivateKey(), 'RS256', ['typ' => 'JWT', 'kid' => 'rsa-1']);

        $this->withSession();
        $result = $this->get('oauth2/logout', ['id_token_hint' => $expired, 'post_logout_redirect_uri' => self::OIDC_LOGOUT]);
        $this->assertSame(self::OIDC_LOGOUT, $result->getRedirectUrl());
    }

    public function testLogoutRedirectValidation(): void
    {
        $ctx = $this->signedInWithIdToken();
        $id  = (string) $ctx['client']['client']->client_id;

        // Unregistered target, unknown client, target without any client: no redirect.
        foreach ([
            ['id_token_hint' => $ctx['tokens']['id_token'], 'post_logout_redirect_uri' => 'https://evil.example.com/'],
            ['client_id' => 'unknown', 'post_logout_redirect_uri' => self::OIDC_LOGOUT],
            ['post_logout_redirect_uri' => self::OIDC_LOGOUT],
            ['id_token_hint' => $ctx['tokens']['id_token'], 'client_id' => 'another-client', 'post_logout_redirect_uri' => self::OIDC_LOGOUT],
        ] as $params) {
            $this->withSession();
            $result = $this->get('oauth2/logout', $params);
            $result->assertStatus(400);
            $this->assertFalse($result->isRedirect());
        }

        // A hint with a forged signature, or an access token as hint, is refused.
        [$h, $p] = explode('.', $ctx['tokens']['id_token']);

        foreach ([$h . '.' . $p . '.AAAA', $ctx['tokens']['access_token']] as $hint) {
            $this->withSession();
            $this->get('oauth2/logout', ['id_token_hint' => $hint, 'client_id' => $id])->assertStatus(400);
        }
        $this->assertTrue(auth('session')->loggedIn());
    }

    public function testLogoutWithoutHintAsksForConfirmation(): void
    {
        $ctx = $this->signedInWithIdToken();
        $this->withSession();
        $result = $this->get('oauth2/logout', [
            'client_id'                => (string) $ctx['client']['client']->client_id,
            'post_logout_redirect_uri' => self::OIDC_LOGOUT,
            'state'                    => 's',
        ]);
        $result->assertStatus(200);
        $result->assertSee('Relying Party');
        $this->assertTrue(auth('session')->loggedIn());
        $pending = $_SESSION[OidcController::LOGOUT_KEY];

        // A forged confirmation id does nothing.
        $this->withSession();
        $this->post('oauth2/logout', ['logout_request' => 'forged', 'decision' => 'logout'])->assertStatus(400);

        $_SESSION[OidcController::LOGOUT_KEY] = $pending;
        $this->withSession();
        $result = $this->post('oauth2/logout', ['logout_request' => $pending['id'], 'decision' => 'logout']);
        $this->assertSame(self::OIDC_LOGOUT . '?state=s', $result->getRedirectUrl());
        $this->assertFalse(auth('session')->loggedIn());
    }

    public function testLogoutWhenAlreadySignedOut(): void
    {
        $this->withSession([]);
        $result = $this->get('oauth2/logout');
        $result->assertStatus(200);
        $result->assertSee(lang('AuthIdentityProvider.logoutDone'));
    }

    public function testConnectedAppsListAndRevoke(): void
    {
        $user   = $this->userWithPassword();
        $client = $this->oidcClient();
        $grant  = $this->codeFor($user, $client);
        $tokens = $this->exchange($client, $grant['code'], $grant['verifier']);

        $this->signedInAs($user);
        $result = $this->get('account/security/apps');
        $result->assertStatus(200);
        $result->assertSee('Relying Party');

        $this->withSession();
        $result = $this->post('account/security/apps/' . $client['client']->client_id . '/revoke');
        $result->assertRedirect();
        $this->assertNull(service('oidcConsentRepository')->findActive((int) $user->id, (int) $client['client']->id));
        $this->refresh($client, $tokens['refresh_token'])->assertJSONFragment(['error' => 'invalid_grant']);

        $this->signedInAs($user);
        $result = $this->get('account/security/apps');
        $result->assertDontSee('Relying Party');

        // Unknown or foreign ids change nothing.
        $this->withSession();
        $this->post('account/security/apps/' . $client['client']->client_id . '/revoke')->assertRedirect();
        $this->assertSame(lang('AuthIdentityProvider.appNotFound'), session('error'));
    }

    public function testConnectedAppsRequireASession(): void
    {
        $this->withSession([]);
        $result = $this->get('account/security/apps');
        $result->assertRedirect();
        $this->assertStringContainsString('login', (string) $result->getRedirectUrl());
    }
}
