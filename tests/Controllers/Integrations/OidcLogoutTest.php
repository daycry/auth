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

namespace Tests\Controllers\Integrations;

use CodeIgniter\Test\FeatureTestTrait;
use CodeIgniter\Test\TestResponse;
use Config\Services;
use Daycry\Auth\Auth as AuthService;
use Daycry\Auth\Commands\PurgeCommand;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\JwksProviderInterface;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Libraries\Jose\Jwk;
use Daycry\Auth\Libraries\Jose\Jws;
use Daycry\Auth\Libraries\Oauth\OauthManager;
use Daycry\Auth\Libraries\Oauth\OidcLogoutManager;
use Daycry\Auth\Models\RememberModel;
use Daycry\Auth\Test\MockInputOutput;
use League\OAuth2\Client\Provider\AbstractProvider;
use League\OAuth2\Client\Provider\GenericResourceOwner;
use League\OAuth2\Client\Token\AccessToken;
use Tests\Support\DatabaseTestCase;

/**
 * T-13: OpenID Connect back-channel logout and RP-initiated logout.
 *
 * @internal
 */
final class OidcLogoutTest extends DatabaseTestCase
{
    use FeatureTestTrait;

    private const ISSUER = 'https://idp.example';
    private const EVENT  = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * @var array<string, string>
     */
    private static array $pems = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->configureProvider();
        Services::injectMock('jwksProvider', new class ([Jwk::fromPem(self::pem('op'), 'k1', 'RS256')]) implements JwksProviderInterface {
            /**
             * @param list<array<string, mixed>> $keys
             */
            public function __construct(private readonly array $keys)
            {
            }

            public function getKeys(string $jwksUri, bool $forceRefresh = false): array
            {
                return $jwksUri === 'https://idp.example/jwks' ? $this->keys : [];
            }
        });
        $this->registerRoutes();
    }

    private static function pem(string $slot): string
    {
        if (! isset(self::$pems[$slot])) {
            $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
            openssl_pkey_export($key, $pem);
            self::$pems[$slot] = $pem;
        }

        return self::$pems[$slot];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function configureProvider(array $overrides = []): void
    {
        $this->injectMockAttributesOAuth(['providers' => ['idp' => array_replace([
            'clientId'                => 'client',
            'clientSecret'            => 'secret',
            'redirectUri'             => 'https://app.example/oauth/callback/idp',
            'urlAuthorize'            => 'https://idp.example/authorize',
            'urlAccessToken'          => 'https://idp.example/token',
            'urlResourceOwnerDetails' => 'https://idp.example/userinfo',
            'issuer'                  => self::ISSUER,
            'oidc'                    => true,
            'backchannelLogout'       => true,
            'jwksUri'                 => 'https://idp.example/jwks',
            'endSessionEndpoint'      => 'https://idp.example/logout',
            'postLogoutRedirectUri'   => 'https://app.example/bye',
        ], $overrides)]]);
    }

    private function registerRoutes(): void
    {
        $routes = service('routes');
        (new AuthService(config('Auth')))->routes($routes, ['routeFilters' => false]);
        Services::injectMock('routes', $routes);
    }

    /**
     * Completes an OIDC login and returns the user.
     */
    private function oidcLogin(string $sub = 'op-sub-1', ?string $sid = 'op-sid-1'): User
    {
        $manager = new OauthManager(config('AuthOAuth'));
        $manager->setProvider('idp')->redirect();
        $state  = session('oauth2state');
        $claims = ['iss' => self::ISSUER, 'aud' => 'client', 'exp' => time() + 60, 'iat' => time(), 'sub' => $sub, 'nonce' => session('oauth2flow')['nonce']];
        if ($sid !== null) {
            $claims['sid'] = $sid;
        }
        $idToken = Base64Url::encode('{"alg":"RS256"}') . '.' . Base64Url::encode((string) json_encode($claims)) . '.sig';

        $provider = $this->createMock(AbstractProvider::class);
        $provider->method('getBaseAccessTokenUrl')->willReturn('https://idp.example/token');
        $provider->method('getAccessToken')->willReturn(new AccessToken(['access_token' => 'at', 'id_token' => $idToken]));
        $provider->method('getResourceOwner')->willReturn(new GenericResourceOwner(['id' => $sub, 'email' => $sub . '@example.com', 'email_verified' => true], 'id'));
        $manager->setProviderInstance($provider, 'idp');

        $user = $manager->handleCallback('code', $state, self::ISSUER);
        $this->assertTrue(auth()->loggedIn());

        return $user;
    }

    /**
     * @param array<string, mixed> $overrides `null` removes a claim.
     * @param array<string, mixed> $header
     */
    private function logoutToken(array $overrides = [], array $header = [], string $slot = 'op'): string
    {
        $claims = array_replace([
            'iss'    => self::ISSUER,
            'aud'    => 'client',
            'iat'    => time(),
            'jti'    => bin2hex(random_bytes(8)),
            'events' => [self::EVENT => (object) []],
            'sid'    => 'op-sid-1',
        ], $overrides);

        return Jws::sign(array_filter($claims, static fn ($v): bool => $v !== null), self::pem($slot), 'RS256', $header + ['kid' => 'k1', 'typ' => 'logout+jwt']);
    }

    private function backchannel(string $token, string $provider = 'idp'): TestResponse
    {
        return $this->post('oauth/backchannel-logout/' . $provider, ['logout_token' => $token]);
    }

    /**
     * Replays a browser session in a fresh request: same session data, new
     * authenticator instances.
     *
     * @param array<string, mixed> $session
     */
    private function sessionIsLoggedIn(array $session): bool
    {
        $_SESSION = $session;
        Services::injectMock('auth', service('auth', false));

        return auth('session')->loggedIn();
    }

    public function testRouteIsOnlyRegisteredWhenAProviderEnablesIt(): void
    {
        $this->assertNotFalse(route_to('oauth-backchannel-logout', 'idp'));

        $this->configureProvider(['backchannelLogout' => false]);
        $this->resetServices();
        $this->configureProvider(['backchannelLogout' => false]);
        $routes = service('routes');
        (new AuthService(config('Auth')))->routes($routes);
        $this->assertFalse(route_to('oauth-backchannel-logout', 'idp'));

        $routes->post('oauth/backchannel-logout/(:segment)', '\Daycry\Auth\Controllers\OidcLogoutController::backchannel/$1');
        Services::injectMock('routes', $routes);
        $this->backchannel($this->logoutToken())->assertStatus(404);
    }

    public function testValidLogoutTokenEndsTheMatchingSession(): void
    {
        $user    = $this->oidcLogin();
        $session = $_SESSION;
        $this->seeInDatabase($this->tables['oidc_sessions'], ['user_id' => $user->id, 'sid' => 'op-sid-1', 'logged_out_at' => null]);
        $this->assertTrue($this->sessionIsLoggedIn($session));

        $response = $this->backchannel($this->logoutToken());
        $response->assertStatus(200);
        $this->assertStringContainsString('no-store', $response->response()->getHeaderLine('Cache-Control'));
        $this->dontSeeInDatabase($this->tables['oidc_sessions'], ['sid' => 'op-sid-1', 'logged_out_at' => null]);

        $this->assertFalse($this->sessionIsLoggedIn($session));
    }

    public function testOtherSidLeavesTheSessionAlone(): void
    {
        $this->oidcLogin();
        $session = $_SESSION;

        $this->backchannel($this->logoutToken(['sid' => 'another-sid']))->assertStatus(200);

        $this->assertTrue($this->sessionIsLoggedIn($session));
    }

    public function testSubjectTokenEndsEverySessionOfTheUser(): void
    {
        $user    = $this->oidcLogin('op-sub-2', null);
        $session = $_SESSION;
        model(RememberModel::class)->rememberUser($user, 'selector-1', hash('sha256', 'v'), date('Y-m-d H:i:s', time() + 3600));

        $this->backchannel($this->logoutToken(['sid' => null, 'sub' => 'op-sub-2']))->assertStatus(200);

        $this->assertFalse($this->sessionIsLoggedIn($session));
        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['selector' => 'selector-1']);
    }

    public function testInvalidLogoutTokensAreRejected(): void
    {
        $this->oidcLogin();
        $session = $_SESSION;

        $invalid = [
            'other key'     => $this->logoutToken([], [], 'attacker'),
            'issuer'        => $this->logoutToken(['iss' => 'https://evil.example']),
            'audience'      => $this->logoutToken(['aud' => 'someone-else']),
            'no events'     => $this->logoutToken(['events' => null]),
            'wrong event'   => $this->logoutToken(['events' => ['urn:other' => (object) []]]),
            'event list'    => $this->logoutToken(['events' => [self::EVENT]]),
            'nonce'         => $this->logoutToken(['nonce' => 'n']),
            'no sub or sid' => $this->logoutToken(['sid' => null]),
            'expired'       => $this->logoutToken(['exp' => time() - 3600]),
            'old iat'       => $this->logoutToken(['iat' => time() - 3600]),
            'future iat'    => $this->logoutToken(['iat' => time() + 3600]),
            'no iat'        => $this->logoutToken(['iat' => null]),
            'no jti'        => $this->logoutToken(['jti' => null]),
            'typ'           => $this->logoutToken([], ['typ' => 'at+jwt']),
            'garbage'       => 'a.b.c',
        ];

        foreach ($invalid as $case => $token) {
            $response = $this->backchannel($token);
            $this->assertSame(400, $response->response()->getStatusCode(), $case);
            $this->assertSame(['error' => 'invalid_request'], json_decode((string) $response->response()->getBody(), true), $case);
        }

        $this->post('oauth/backchannel-logout/idp', [])->assertStatus(400);
        $this->assertTrue($this->sessionIsLoggedIn($session));
    }

    public function testReplayedLogoutTokenIsRejected(): void
    {
        $token = $this->logoutToken(['sid' => 'unused']);

        $this->backchannel($token)->assertStatus(200);
        $this->backchannel($token)->assertStatus(400);
    }

    public function testRpInitiatedLogoutRedirectsToTheProvider(): void
    {
        $this->oidcLogin();
        $idToken = session(OidcLogoutManager::SESSION_KEY)['id_token'];
        $session = $_SESSION;

        $response = $this->withSession($session)->get('logout');
        $response->assertRedirect();
        $location = $response->response()->getHeaderLine('Location');
        $this->assertStringStartsWith('https://idp.example/logout?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertSame($idToken, $query['id_token_hint']);
        $this->assertSame('client', $query['client_id']);
        $this->assertSame('https://app.example/bye', $query['post_logout_redirect_uri']);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $query['state']);
        $this->assertSame($query['state'], session('oidc_logout_state'));

        // The local provider session is closed as well.
        $this->dontSeeInDatabase($this->tables['oidc_sessions'], ['sid' => 'op-sid-1', 'logged_out_at' => null]);
    }

    public function testPurgeRemovesOldProviderSessions(): void
    {
        $this->oidcLogin();
        auth()->logout();
        $this->oidcLogin('op-sub-3', 'op-sid-3');
        $old = date('Y-m-d H:i:s', time() - 40 * 86400);
        $this->db->table($this->tables['oidc_sessions'])->update(['created_at' => $old]);
        $this->dontSeeInDatabase($this->tables['oidc_sessions'], ['sid' => 'op-sid-1', 'logged_out_at' => null]);
        $this->db->table($this->tables['oidc_sessions'])->where('sid', 'op-sid-1')->update(['logged_out_at' => $old]);

        PurgeCommand::setInputOutput(new MockInputOutput());
        command('auth:purge');
        PurgeCommand::resetInputOutput();

        $this->dontSeeInDatabase($this->tables['oidc_sessions'], ['sid' => 'op-sid-1']);
        $this->seeInDatabase($this->tables['oidc_sessions'], ['sid' => 'op-sid-3']);
    }

    public function testProvidersWithoutLogoutOptionsAreUntouched(): void
    {
        $this->configureProvider(['backchannelLogout' => false, 'endSessionEndpoint' => null]);
        $this->oidcLogin();

        $this->assertNull(session(OidcLogoutManager::SESSION_KEY));
        $this->assertSame(0, $this->db->table($this->tables['oidc_sessions'])->countAllResults());

        $response = $this->withSession($_SESSION)->get('logout');
        $this->assertStringStartsNotWith('https://idp.example', $response->response()->getHeaderLine('Location'));
    }
}
