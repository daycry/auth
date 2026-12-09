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
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Controllers\OidcController;
use Daycry\Auth\Entities\OidcAuthorizationCode;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\OidcAuthorizationCodeModel;
use Tests\Support\Oidc\OidcFeatureTestCase;

/**
 * Authorization endpoint of the OpenID Connect provider.
 *
 * @internal
 */
final class OidcAuthorizationTest extends OidcFeatureTestCase
{
    /**
     * @return array{client: OidcClient, secret: string|null}
     */
    private function trustedClient(): array
    {
        return $this->oidcClient(OidcClient::AUTH_BASIC, ['openid', 'profile', 'email', 'offline_access'], true);
    }

    /**
     * Asserts an error redirected to the client, with state and iss.
     */
    private function assertRedirectedError(string $location, string $error): void
    {
        $this->assertStringStartsWith(self::OIDC_REDIRECT . '?', $location);
        $query = $this->redirectQuery($location);
        $this->assertSame($error, $query['error'] ?? null, $location);
        $this->assertSame('state-123', $query['state']);
        $this->assertSame(self::OIDC_ISSUER, $query['iss']);
        $this->assertArrayNotHasKey('code', $query);
    }

    private function assertNoCodeIssued(): void
    {
        $this->assertSame(0, model(OidcAuthorizationCodeModel::class)->countAllResults());
    }

    public function testUnknownClientRendersAnErrorPageWithoutRedirecting(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $params        = $this->authorizeParams($client['client'], $challenge, ['client_id' => 'does-not-exist']);

        $result = $this->authorize($params);
        $result->assertStatus(400);
        $this->assertFalse($result->isRedirect());
        $result->assertSee('invalid_client');

        service('oidcClientRepository')->revoke((string) $client['client']->client_id);
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge));
        $result->assertStatus(400);
        $this->assertFalse($result->isRedirect());
    }

    public function testMismatchedRedirectUriIsNeverRedirectedTo(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();

        foreach (['https://evil.example.com/callback', self::OIDC_REDIRECT . '/', self::OIDC_REDIRECT . '?x=1', strtoupper(self::OIDC_REDIRECT), ''] as $uri) {
            $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['redirect_uri' => $uri, 'response_type' => 'token']));
            $result->assertStatus(400);
            $this->assertFalse($result->isRedirect(), 'Redirected to ' . $uri);
        }
        $this->assertNoCodeIssued();
    }

    public function testRedirectableErrorsCarryStateAndIssuer(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $this->signedInAs($this->userWithPassword());

        $cases = [
            'unsupported_response_type' => ['response_type' => 'token'],
            'invalid_scope'             => ['scope' => 'profile email'],
            'request_not_supported'     => ['request' => 'eyJhbGciOiJub25lIn0.e30.'],
        ];

        foreach ($cases as $error => $extra) {
            $result = $this->authorize($this->authorizeParams($client['client'], $challenge, $extra));
            $result->assertRedirect();
            $this->assertRedirectedError($result->getRedirectUrl(), $error);
        }

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['prompt' => 'none login']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'invalid_request');
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['max_age' => '-1']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'invalid_request');
        $this->assertNoCodeIssued();
    }

    public function testAuthorizationIgnoresAMalformedOptionalLoginHint(): void
    {
        [, $challenge]        = $this->pkce();
        $client               = $this->trustedClient();
        $params               = $this->authorizeParams($client['client'], $challenge);
        $params['login_hint'] = ['optional-hint'];

        $request = service('oidcProvider')->validateAuthorizationRequest($params);

        $this->assertNull($request['login_hint']);
        $this->assertSame('state-123', $request['state']);
    }

    public function testPkceIsRequiredAndPlainIsRefused(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $public        = $this->oidcClient(OidcClient::AUTH_NONE, ['openid'], true);
        $this->signedInAs($this->userWithPassword());

        // Missing PKCE: refused for public and (by default) confidential clients.
        foreach ([$client, $public] as $c) {
            $result = $this->authorize($this->authorizeParams($c['client'], null));
            $this->assertRedirectedError($result->getRedirectUrl(), 'invalid_request');
        }

        // plain, an implicit (default plain) method, and a malformed challenge.
        $result = $this->authorize($this->authorizeParams($client['client'], null, ['code_challenge' => $challenge, 'code_challenge_method' => 'plain']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'invalid_request');
        $result = $this->authorize($this->authorizeParams($client['client'], null, ['code_challenge' => $challenge]));
        $this->assertRedirectedError($result->getRedirectUrl(), 'invalid_request');
        $result = $this->authorize($this->authorizeParams($client['client'], null, ['code_challenge' => 'short', 'code_challenge_method' => 'S256']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'invalid_request');
        $this->assertNoCodeIssued();

        // Confidential clients may be exempted, public clients never.
        $this->enableOidc(['requirePkceForConfidentialClients' => false]);
        $this->signedInAs($this->userWithPassword('second@example.com'));
        $result = $this->authorize($this->authorizeParams($client['client'], null));
        $this->assertArrayHasKey('code', $this->redirectQuery($result->getRedirectUrl()));
        $result = $this->authorize($this->authorizeParams($public['client'], null));
        $this->assertRedirectedError($result->getRedirectUrl(), 'invalid_request');
    }

    public function testUnauthenticatedUserSignsInThenResumesFromServerSideState(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $user          = $this->userWithPassword('resume@example.com');

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['login_hint' => 'resume@example.com']));
        $result->assertRedirect();
        $this->assertStringContainsString('/login', (string) $result->getRedirectUrl());
        $resume = session()->getTempdata('beforeLoginUrl');
        $this->assertMatchesRegularExpression('#oauth2/authorize/resume/[a-f0-9]{32}$#', (string) $resume);
        $this->assertSame('resume@example.com', $_SESSION['_ci_old_input']['post']['email']);

        // Sign in within the same session, then come back.
        Services::resetSingle('auth');
        $this->actingAs($user);
        $this->withSession();
        $path   = 'oauth2/authorize/resume/' . basename((string) $resume);
        $result = $this->get($path);
        $result->assertRedirect();
        $query = $this->redirectQuery($result->getRedirectUrl());
        $this->assertArrayHasKey('code', $query);
        $this->assertSame('state-123', $query['state']);

        // The pending request is single use.
        $this->withSession();
        $this->get($path)->assertStatus(400);
        // Unknown ids are refused.
        $this->withSession();
        $this->get('oauth2/authorize/resume/' . str_repeat('a', 32))->assertStatus(400);
    }

    public function testPendingActionMustCompleteFirst(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $user          = $this->userWithPassword();

        $_SESSION = [];
        Services::resetSingle('auth');
        $this->actingAs($user, true);
        $_SESSION['user']['auth_action'] = 'Daycry\Auth\Authentication\Actions\Email2FA';
        $result                          = $this->authorize($this->authorizeParams($client['client'], $challenge));
        $result->assertRedirect();
        $this->assertStringContainsString('auth/a/show', (string) $result->getRedirectUrl());
        $this->assertNoCodeIssued();
    }

    public function testPromptNone(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->oidcClient();

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['prompt' => 'none']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'login_required');

        $this->signedInAs($this->userWithPassword());
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['prompt' => 'none']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'consent_required');

        $this->ageSignIn(3600);
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['prompt' => 'none', 'max_age' => '60']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'login_required');
        $this->assertNoCodeIssued();
    }

    public function testPromptLoginForcesANewSignIn(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $user          = $this->userWithPassword();
        $this->signedInAs($user);

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['prompt' => 'login']));
        $result->assertRedirect();
        $this->assertStringContainsString('/login', (string) $result->getRedirectUrl());
        $this->assertFalse(auth('session')->loggedIn());
        $this->assertNoCodeIssued();

        $resume = (string) session()->getTempdata('beforeLoginUrl');
        Services::resetSingle('auth');
        $this->actingAs($user);
        $this->withSession();
        $result = $this->get('oauth2/authorize/resume/' . basename($resume));
        $this->assertArrayHasKey('code', $this->redirectQuery($result->getRedirectUrl()));
    }

    public function testMaxAgeForcesReauthenticationOfAnOldSignIn(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $user          = $this->userWithPassword();

        $this->signedInAs($user);
        $this->ageSignIn(3600);
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['max_age' => '300']));
        $this->assertStringContainsString('/login', (string) $result->getRedirectUrl());
        $this->assertNoCodeIssued();

        // A recent interactive sign-in satisfies max_age, and auth_time is kept.
        $this->signedInAs($user);
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['max_age' => '300']));
        $this->assertArrayHasKey('code', $this->redirectQuery($result->getRedirectUrl()));
        $code = model(OidcAuthorizationCodeModel::class)->first();
        $this->assertSame((int) $_SESSION[Session::AUTHENTICATED_AT_KEY], $code->auth_time);

        // max_age=0 works like prompt=login without looping.
        $this->ageSignIn(2);
        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['max_age' => '0']));
        $this->assertStringContainsString('/login', (string) $result->getRedirectUrl());
        $resume = (string) session()->getTempdata('beforeLoginUrl');
        Services::resetSingle('auth');
        $this->actingAs($user);
        $this->withSession();
        $result = $this->get('oauth2/authorize/resume/' . basename($resume));
        $this->assertArrayHasKey('code', $this->redirectQuery($result->getRedirectUrl()));
    }

    public function testBannedUserIsRefused(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $user          = $this->userWithPassword();
        $this->signedInAs($user);
        $user->ban('abuse');

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge));
        $this->assertRedirectedError($result->getRedirectUrl(), 'access_denied');
        $this->assertNoCodeIssued();
    }

    public function testMfaPolicyMustBeSatisfiedFirst(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $this->injectMockAttributesSecurity(['mfaRequired' => true, 'requestLimit' => 10000]);
        $user = $this->userWithPassword();
        $this->signedInAs($user);

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge));
        $result->assertRedirect();
        $this->assertStringContainsString('account/security', (string) $result->getRedirectUrl());

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, ['prompt' => 'none']));
        $this->assertRedirectedError($result->getRedirectUrl(), 'interaction_required');
        $this->assertNoCodeIssued();
    }

    public function testConsentDenialAndPromptConsent(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->oidcClient();
        $user          = $this->userWithPassword();
        $this->signedInAs($user);

        $this->authorize($this->authorizeParams($client['client'], $challenge))->assertStatus(200);
        $id = (string) array_key_first($_SESSION[OidcController::REQUESTS_KEY]);

        // Another account cannot answer this consent request.
        $other = $this->userWithPassword('other@example.com');
        $saved = $_SESSION[OidcController::REQUESTS_KEY];
        $this->signedInAs($other);
        $_SESSION[OidcController::REQUESTS_KEY] = $saved;
        $this->withSession();
        $this->post('oauth2/authorize/consent', ['request_id' => $id, 'decision' => 'allow'])->assertStatus(400);

        $this->signedInAs($user);
        $_SESSION[OidcController::REQUESTS_KEY] = $saved;
        $this->withSession();
        $result = $this->post('oauth2/authorize/consent', ['request_id' => $id, 'decision' => 'deny']);
        $this->assertRedirectedError($result->getRedirectUrl(), 'access_denied');
        $this->assertNull(service('oidcConsentRepository')->findActive((int) $user->id, (int) $client['client']->id));

        // Granted consent is reused, unless prompt=consent asks again.
        service('oidcConsentRepository')->grant((int) $user->id, (int) $client['client']->id, ['openid', 'profile', 'email', 'offline_access']);
        $this->authorize($this->authorizeParams($client['client'], $challenge))->assertRedirect();
        $this->authorize($this->authorizeParams($client['client'], $challenge, ['prompt' => 'consent']))->assertStatus(200);

        // Asking for more than was granted shows the screen again.
        service('oidcConsentRepository')->revoke((int) $user->id, (int) $client['client']->id);
        service('oidcConsentRepository')->grant((int) $user->id, (int) $client['client']->id, ['openid']);
        $this->authorize($this->authorizeParams($client['client'], $challenge))->assertStatus(200);
    }

    public function testDuplicateParametersAreRejected(): void
    {
        $client = $this->trustedClient();
        $this->withSession();
        $result = $this->get('oauth2/authorize?client_id=' . $client['client']->client_id . '&client_id=x&response_type=code');
        $result->assertStatus(400);
        $this->assertFalse($result->isRedirect());
    }

    public function testScopesAreLimitedToTheClientAndSupportedOnes(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->oidcClient(OidcClient::AUTH_BASIC, ['openid', 'email'], true);
        $this->signedInAs($this->userWithPassword());

        $this->authorize($this->authorizeParams($client['client'], $challenge, ['scope' => 'openid email profile offline_access unknown']));
        $code = model(OidcAuthorizationCodeModel::class)->first();
        $this->assertInstanceOf(OidcAuthorizationCode::class, $code);
        $this->assertSame(['openid', 'email'], $code->scopeList());
    }

    public function testNativeAppRedirectSchemeIsKept(): void
    {
        [, $challenge] = $this->pkce();
        $native        = 'com.example.app:/oauth2redirect';
        $client        = service('oidcClientRepository')->create('Native', [$native], [], ['openid'], OidcClient::AUTH_NONE, true)['client'];
        $this->signedInAs($this->userWithPassword());

        $result = $this->authorize($this->authorizeParams($client, $challenge, ['redirect_uri' => $native, 'scope' => 'openid']));
        $result->assertRedirect();
        $this->assertStringStartsWith($native . '?code=', $result->getRedirectUrl());
    }

    public function testUserWithoutSessionStampHasNoAuthTime(): void
    {
        [, $challenge] = $this->pkce();
        $client        = $this->trustedClient();
        $user          = $this->userWithPassword();
        $this->signedInAs($user);
        unset($_SESSION[Session::AUTHENTICATED_AT_KEY]);

        $this->authorize($this->authorizeParams($client['client'], $challenge));
        $this->assertNull(model(OidcAuthorizationCodeModel::class)->first()->auth_time);
        $this->assertInstanceOf(User::class, auth('session')->user());
    }
}
