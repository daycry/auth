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
use Config\Services;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Libraries\Sso\OidcClient;
use Daycry\Auth\Models\UserModel;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Support\ComposableUserProvider;
use Tests\Support\ProvisionedUser;
use Tests\Support\Sso\FakeOidcProvider;
use Tests\Support\Sso\SsoTestCase;

/**
 * OIDC authorization code + PKCE with locally signed ID tokens.
 *
 * @internal
 */
final class OidcSsoTest extends SsoTestCase
{
    private SsoConnection $oidc;
    private FakeOidcProvider $idp;

    protected function setUp(): void
    {
        parent::setUp();
        $this->idp = new FakeOidcProvider();
        Services::injectMock('ssoOidcClient', $this->idp);
        Services::injectMock('jwksProvider', $this->idp);

        $this->oidc = $this->connection('oidc', FakeOidcProvider::connectionConfig(), ['jit_provisioning' => true]);
    }

    /**
     * Starts the sign-in; returns the authorization request parameters.
     *
     * @return array<string, string>
     */
    private function start(): array
    {
        $result = $this->get('sso/' . $this->oidc->uuid);
        $result->assertRedirect();
        $url = $result->getRedirectUrl();
        $this->assertStringStartsWith(FakeOidcProvider::ISSUER . '/authorize?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    private function oidcCallback(array $query): TestResponse
    {
        Services::injectMock('ssoOidcClient', $this->idp);
        Services::injectMock('jwksProvider', $this->idp);

        return $this->continueSession()->get('sso/oidc/' . $this->oidc->uuid . '/callback?' . http_build_query($query));
    }

    private function assertRejected(TestResponse $result): void
    {
        $result->assertRedirectTo(url_to('sso-login'));
        $this->assertNull($this->loggedInUserId(), 'The user must not be signed in.');
    }

    public function testAuthorizationRequestUsesPkceStateAndNonce(): void
    {
        $query = $this->start();

        $this->assertSame('code', $query['response_type']);
        $this->assertSame(FakeOidcProvider::CLIENT_ID, $query['client_id']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame(OidcClient::challenge((string) $this->flow()['verifier']), $query['code_challenge']);
        $this->assertSame($this->flow()['state'], $query['state']);
        $this->assertSame($this->flow()['nonce'], $query['nonce']);
        $this->assertSame(url_to('sso-oidc-callback', $this->oidc->uuid), $query['redirect_uri']);
    }

    #[TestWith([false])]
    #[TestWith([true])]
    public function testSuccessfulSignInVerifiesTheIdTokenAndProvisions(bool $customProvider): void
    {
        if ($customProvider) {
            $this->injectMockAttributes(['userProvider' => ComposableUserProvider::class]);
        }

        $query             = $this->start();
        $this->idp->claims = ['groups' => ['Admins']];

        $this->oidcCallback(['code' => 'good-code', 'state' => $query['state']])->assertRedirectTo(config('Auth')->loginRedirect());
        if ($customProvider) {
            $this->assertInstanceOf(ProvisionedUser::class, auth('session')->user());
        }

        $userId = $this->loggedInUserId();
        $this->assertNotNull($userId);
        $this->assertSame([], $this->flow(), 'The flow is single use.');
        $this->assertSame(OidcClient::challenge($this->idp->lastTokenRequest['code_verifier']), $query['code_challenge'], 'The PKCE verifier is sent to the token endpoint.');
        $this->assertSame('admin', $this->orgRepository()->membership($this->org->id, $userId)->role);
        $this->seeInDatabase($this->tables['identities'], ['user_id' => $userId, 'type' => IdentityType::ssoConnection((string) $this->oidc->uuid), 'secret' => 'oidc-subject-1']);
    }

    public function testStateMismatchAndReusedCallbacksAreRejected(): void
    {
        $query = $this->start();
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => 'forged']));

        // The flow was consumed by the failed attempt: even the right state fails now.
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));
    }

    public function testNonceMismatchIsRejected(): void
    {
        $query            = $this->start();
        $this->idp->nonce = 'another-nonce';

        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));
    }

    public function testWrongAudienceAndAzpAreRejected(): void
    {
        $query             = $this->start();
        $this->idp->claims = ['aud' => 'someone-else'];
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));

        $query             = $this->start();
        $this->idp->claims = ['aud' => [FakeOidcProvider::CLIENT_ID, 'other'], 'azp' => 'other'];
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));

        $query             = $this->start();
        $this->idp->claims = ['aud' => [FakeOidcProvider::CLIENT_ID, 'other']];
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));
    }

    public function testExpiredOrFutureTokensAreRejected(): void
    {
        $query             = $this->start();
        $this->idp->claims = ['exp' => time() - 3600, 'iat' => time() - 7200];
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));

        $query             = $this->start();
        $this->idp->claims = ['iat' => time() + 3600];
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));
    }

    public function testWrongIssuerOrUnknownSigningKeyIsRejected(): void
    {
        $query             = $this->start();
        $this->idp->claims = ['iss' => 'https://evil.example.test'];
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));

        $query               = $this->start();
        $this->idp->claims   = [];
        $this->idp->signWith = 'attacker';
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));
    }

    public function testRfc9207IssuerParameter(): void
    {
        $query = $this->start();
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state'], 'iss' => 'https://mix-up.example.test']));

        $this->idp->issParameterSupported = true;
        service('cache')->clean();
        $query = $this->start();
        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));

        $query = $this->start();
        $this->oidcCallback(['code' => 'good-code', 'state' => $query['state'], 'iss' => FakeOidcProvider::ISSUER])->assertRedirect();
        $this->assertNotNull($this->loggedInUserId());
    }

    public function testUnverifiedEmailIsNeverLinked(): void
    {
        $existing          = $this->userWithEmail('jane@acme.test');
        $query             = $this->start();
        $this->idp->claims = ['email_verified' => false];

        $this->assertRejected($this->oidcCallback(['code' => 'good-code', 'state' => $query['state']]));
        $this->dontSeeInDatabase($this->tables['identities'], ['user_id' => $existing->id, 'type' => IdentityType::ssoConnection((string) $this->oidc->uuid)]);
    }

    public function testIdpErrorAndBadCodeAreRejected(): void
    {
        $query = $this->start();
        $this->assertRejected($this->oidcCallback(['error' => 'access_denied', 'state' => $query['state']]));

        $query = $this->start();
        $this->assertRejected($this->oidcCallback(['code' => 'bad-code', 'state' => $query['state']]));
    }

    public function testSecondSignInReusesTheIdentity(): void
    {
        $query = $this->start();
        $this->oidcCallback(['code' => 'good-code', 'state' => $query['state']])->assertRedirect();
        $first = $this->loggedInUserId();

        $_SESSION = [];
        $query    = $this->start();
        $this->oidcCallback(['code' => 'good-code', 'state' => $query['state']])->assertRedirect();

        $this->assertSame($first, $this->loggedInUserId());
        $this->assertCount(1, model(UserModel::class)->findAll());
    }

    public function testDiscoveryRedirectsKnownDomainsAndAnswersUnknownOnesGenerically(): void
    {
        $known = $this->post('sso/login', ['email' => 'Someone@ACME.test']);
        $known->assertRedirect();
        $this->assertStringStartsWith(FakeOidcProvider::ISSUER . '/authorize?', $known->getRedirectUrl());
        $this->assertStringContainsString('login_hint=someone%40acme.test', (string) $known->getRedirectUrl());

        $_SESSION = [];
        Services::resetSingle('negotiator'); // bound to the previous request
        $unknown = $this->withHeaders(['Accept' => 'application/json'])->post('sso/login', ['email' => 'someone@nowhere.test']);
        $unknown->assertStatus(200);
        $unknown->assertJSONFragment(['status' => 'unavailable']);
        $this->assertSame([], $this->flow());

        service('ssoConnectionRepository')->update($this->oidc, ['enabled' => false]);
        $disabled = $this->withHeaders(['Accept' => 'application/json'])->post('sso/login', ['email' => 'someone@acme.test']);
        $this->assertSame((string) $unknown->response()->getBody(), (string) $disabled->response()->getBody(), 'A disabled connection looks like an unknown domain.');
    }

    public function testRoutesAreAbsentWhenSsoIsDisabled(): void
    {
        setting('AuthOrganizations.ssoEnabled', false);

        $this->get('sso/' . $this->oidc->uuid)->assertStatus(404);
        $this->get('sso/login')->assertStatus(404);
    }
}
