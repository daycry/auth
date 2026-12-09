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

use CodeIgniter\I18n\Time;
use CodeIgniter\Test\FeatureTestTrait;
use CodeIgniter\Test\TestResponse;
use Config\Services;
use Daycry\Auth\Auth as AuthService;
use Daycry\Auth\Authentication\JWT\Adapters\DaycryJWTAdapter;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;

/**
 * T-11: RFC 7662 token introspection.
 *
 * @internal
 */
final class IntrospectionControllerTest extends DatabaseTestCase
{
    use FeatureTestTrait;

    private const SECRET = 'client-secret-value';

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->injectMockAttributesSecurity(['introspection' => [
            'enabled' => true,
            'clients' => ['resource-server' => hash('sha256', self::SECRET)],
            'scope'   => 'tokens.introspect',
        ]]);
        $this->registerRoutes();

        /** @var User $user */
        $user       = fake(UserModel::class, ['username' => 'introspected']);
        $this->user = model(UserModel::class)->findById($user->id);
    }

    private function registerRoutes(): void
    {
        $routes = service('routes');
        (new AuthService(config('Auth')))->routes($routes);
        Services::injectMock('routes', $routes);
    }

    /**
     * @param array<string, string> $body
     */
    private function introspect(array $body, ?string $authorization = null): TestResponse
    {
        $authorization ??= 'Basic ' . base64_encode('resource-server:' . self::SECRET);

        return $this->withHeaders(['Authorization' => $authorization])->post('auth/introspect', $body);
    }

    /**
     * @return array<string, mixed>
     */
    private function json(TestResponse $response): array
    {
        return json_decode((string) $response->getJSON(), true);
    }

    private function assertInactive(TestResponse $response): void
    {
        $response->assertStatus(200);
        $this->assertSame(['active' => false], json_decode((string) $response->response()->getBody(), true));
        $this->assertStringContainsString('no-store', $response->response()->getHeaderLine('Cache-Control'));
    }

    private function jwt(?User $user = null, array $extra = []): string
    {
        $user ??= $this->user;

        return (new DaycryJWTAdapter())->encode(['uid' => $user->id, 'tv' => (int) ($user->token_version ?? 0), 'mfa' => false] + $extra);
    }

    public function testRouteIsNotRegisteredAndControllerIs404WhenDisabled(): void
    {
        $this->injectMockAttributesSecurity(['introspection' => ['enabled' => false, 'clients' => [], 'scope' => 'tokens.introspect']]);
        $this->resetServices();
        $this->injectMockAttributesSecurity(['introspection' => ['enabled' => false, 'clients' => [], 'scope' => 'tokens.introspect']]);
        $routes = service('routes');
        (new AuthService(config('Auth')))->routes($routes);
        $this->assertFalse(route_to('token-introspection'));

        $routes->post('auth/introspect', '\Daycry\Auth\Controllers\IntrospectionController::introspect');
        Services::injectMock('routes', $routes);
        $this->introspect(['token' => 'x'])->assertStatus(404);
    }

    public function testUnauthenticatedCallerGets401WithChallenge(): void
    {
        $response = $this->post('auth/introspect', ['token' => 'x']);
        $response->assertStatus(401);
        $this->assertStringContainsString('Basic', $response->response()->getHeaderLine('WWW-Authenticate'));
        $this->assertSame(['error' => 'invalid_client'], $this->json($response));

        $this->introspect(['token' => 'x'], 'Basic ' . base64_encode('resource-server:wrong'))->assertStatus(401);
        $this->introspect(['token' => 'x'], 'Basic ' . base64_encode('unknown:' . self::SECRET))->assertStatus(401);
        $this->introspect(['token' => 'x'], 'Basic !!!')->assertStatus(401);
        $this->introspect(['token' => 'x'], 'Bearer not-a-token')->assertStatus(401);
    }

    public function testMissingTokenIsInvalidRequest(): void
    {
        $response = $this->introspect([]);
        $response->assertStatus(400);
        $this->assertSame(['error' => 'invalid_request'], $this->json($response));
    }

    public function testUnknownTokenIsInactive(): void
    {
        $this->assertInactive($this->introspect(['token' => 'garbage']));
        $this->assertInactive($this->introspect(['token' => str_repeat('a', 20000)]));
        $this->assertInactive($this->introspect(['token' => 'a.b.c']));
    }

    public function testActiveAccessToken(): void
    {
        $token = $this->user->generateAccessToken('cli', ['users.read', 'users.write']);

        $response = $this->introspect(['token' => $token->raw_token, 'token_type_hint' => 'access_token']);
        $response->assertStatus(200);
        $this->assertStringContainsString('no-store', $response->response()->getHeaderLine('Cache-Control'));
        $body = $this->json($response);
        $this->assertTrue($body['active']);
        $this->assertSame('users.read users.write', $body['scope']);
        $this->assertSame($this->user->uuid, $body['sub']);
        $this->assertSame('Bearer', $body['token_type']);
        $this->assertSame('introspected', $body['username']);
        $this->assertIsInt($body['iat']);
        $this->assertArrayNotHasKey('cnf', $body);
    }

    public function testRevokedExpiredAndBannedAccessTokensAreInactive(): void
    {
        $revoked = $this->user->generateAccessToken('revoked');
        $this->user->revokeAccessToken($revoked->raw_token);
        $this->assertInactive($this->introspect(['token' => $revoked->raw_token]));

        $stale = $this->user->generateAccessToken('stale');
        model(UserIdentityModel::class)->builder()->where('id', $stale->id)
            ->update(['last_used_at' => Time::now()->subYears(5)->format('Y-m-d H:i:s')]);
        $this->assertInactive($this->introspect(['token' => $stale->raw_token]));

        $live = $this->user->generateAccessToken('live');
        $this->user->ban('nope');
        $this->assertInactive($this->introspect(['token' => $live->raw_token]));
    }

    public function testJwtAccessToken(): void
    {
        $body = $this->json($this->introspect(['token' => $this->jwt()]));

        $this->assertTrue($body['active']);
        $this->assertSame($this->user->uuid, $body['sub']);
        $this->assertSame('Bearer', $body['token_type']);
        $this->assertIsInt($body['exp']);
        $this->assertIsInt($body['iat']);
        $this->assertGreaterThan($body['iat'], $body['exp']);
    }

    public function testBoundJwtExposesConfirmation(): void
    {
        $body = $this->json($this->introspect(['token' => $this->jwt(null, ['cnf' => ['jkt' => 'thumb']])]));

        $this->assertSame('DPoP', $body['token_type']);
        $this->assertSame(['jkt' => 'thumb'], $body['cnf']);
    }

    public function testTamperedRevokedAndBannedJwtsAreInactive(): void
    {
        $jwt   = $this->jwt();
        $parts = explode('.', $jwt);
        $this->assertInactive($this->introspect(['token' => $parts[0] . '.' . $parts[1] . '.' . strrev($parts[2])]));

        $this->user->revokeIssuedTokens();
        $this->assertInactive($this->introspect(['token' => $jwt]));

        $fresh = $this->jwt(model(UserModel::class)->findById($this->user->id));
        $this->assertTrue($this->json($this->introspect(['token' => $fresh]))['active']);
        $this->user->ban();
        $this->assertInactive($this->introspect(['token' => $fresh]));
    }

    public function testUnboundJwtIsInactiveWhenDpopIsRequired(): void
    {
        $this->injectMockAttributesSecurity(['dpop' => ['enabled' => true, 'required' => true, 'algorithms' => ['ES256'], 'proofLifetime' => 300, 'nonce' => false]]);

        $this->assertInactive($this->introspect(['token' => $this->jwt()]));
    }

    public function testRefreshTokenLifecycle(): void
    {
        $repository = service('jwtTokenRepository');
        $expires    = Time::now()->addHours(1)->format('Y-m-d H:i:s');
        $repository->createRefreshToken((int) $this->user->id, 'refresh-1', $expires);

        $body = $this->json($this->introspect(['token' => 'refresh-1', 'token_type_hint' => 'refresh_token']));
        $this->assertTrue($body['active']);
        $this->assertSame('refresh_token', $body['token_type']);
        $this->assertSame(Time::parse($expires)->getTimestamp(), $body['exp']);

        $this->assertTrue($repository->rotateRefreshToken((int) $this->user->id, 'refresh-1', 'refresh-2', $expires));
        $this->assertInactive($this->introspect(['token' => 'refresh-1']));
        $this->assertTrue($this->json($this->introspect(['token' => 'refresh-2']))['active']);

        // Reuse of the consumed token revokes the whole family.
        $this->assertFalse($repository->rotateRefreshToken((int) $this->user->id, 'refresh-1', 'refresh-3', $expires));
        $this->assertInactive($this->introspect(['token' => 'refresh-2']));

        $repository->createRefreshToken((int) $this->user->id, 'refresh-expired', Time::now()->subMinutes(1)->format('Y-m-d H:i:s'));
        $this->assertInactive($this->introspect(['token' => 'refresh-expired']));
    }

    public function testScopedAccessTokenMayIntrospectButWildcardMayNot(): void
    {
        $target = $this->user->generateAccessToken('target');

        /** @var User $service */
        $service = fake(UserModel::class);
        $scoped  = $service->generateAccessToken('rs', ['tokens.introspect']);
        $wild    = $service->generateAccessToken('wild', ['*']);

        $this->assertTrue($this->json($this->introspect(['token' => $target->raw_token], 'Bearer ' . $scoped->raw_token))['active']);
        $this->introspect(['token' => $target->raw_token], 'Bearer ' . $wild->raw_token)->assertStatus(401);

        $service->ban();
        $this->introspect(['token' => $target->raw_token], 'Bearer ' . $scoped->raw_token)->assertStatus(401);
    }
}
