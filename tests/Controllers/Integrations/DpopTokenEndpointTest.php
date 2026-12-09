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
use Daycry\Auth\Authentication\JWT\Adapters\DaycryJWTAdapter;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Interfaces\SenderConstrainedRefreshTokenInterface;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;
use Tests\Support\DpopTestKey;

/**
 * T-12: DPoP proofs at the JWT token endpoints (login / refresh).
 *
 * @internal
 */
final class DpopTokenEndpointTest extends DatabaseTestCase
{
    use FeatureTestTrait;

    protected $namespace = 'Daycry\Auth';

    protected function setUp(): void
    {
        parent::setUp();

        $routes = service('routes');
        $routes->post('auth/jwt/login', '\Daycry\Auth\Controllers\JwtController::login', ['as' => 'jwt-login']);
        $routes->post('auth/jwt/refresh', '\Daycry\Auth\Controllers\JwtController::refresh', ['as' => 'jwt-refresh']);
        Services::injectMock('routes', $routes);

        $user        = fake(UserModel::class);
        $user->email = 'dpop@example.com';
        model(UserModel::class)->save($user);
        $this->db->table($this->tables['identities'])->truncate();
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => 'dpop@example.com', 'password' => 'secret123']);
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function enable(array $overrides = []): void
    {
        $this->injectMockAttributesSecurity(['dpop' => array_replace([
            'enabled'       => true,
            'required'      => false,
            'algorithms'    => ['ES256', 'RS256'],
            'proofLifetime' => 300,
            'nonce'         => false,
        ], $overrides)]);
    }

    private function url(string $path): string
    {
        return site_url($path);
    }

    private function login(?string $proof = null): TestResponse
    {
        $request = $proof === null ? $this : $this->withHeaders(['DPoP' => $proof]);

        return $request->post('auth/jwt/login', ['email' => 'dpop@example.com', 'password' => 'secret123']);
    }

    /**
     * @param array<string, mixed> $tokens
     */
    private function refresh(array $tokens, ?string $proof = null): TestResponse
    {
        $request = $proof === null ? $this : $this->withHeaders(['DPoP' => $proof]);

        return $request->post('auth/jwt/refresh', ['user_id' => $tokens['user_id'], 'refresh_token' => $tokens['refresh_token']]);
    }

    /**
     * @return array<string, mixed>
     */
    private function json(TestResponse $response): array
    {
        return json_decode((string) $response->getJSON(), true);
    }

    private function assertDpopError(TestResponse $response, string $error = 'invalid_dpop_proof'): void
    {
        $response->assertStatus(400);
        $this->assertSame($error, $this->json($response)['error']);
    }

    public function testDisabledDpopIgnoresTheHeader(): void
    {
        $key    = new DpopTestKey();
        $tokens = $this->json($this->login($key->proof('POST', $this->url('auth/jwt/login'))));

        $this->assertSame('Bearer', $tokens['token_type']);
        $this->assertArrayNotHasKey('cnf', (new DaycryJWTAdapter())->decode($tokens['access_token']));
    }

    public function testLoginWithAValidProofBindsBothTokens(): void
    {
        $this->enable();
        $key      = new DpopTestKey();
        $response = $this->login($key->proof('POST', $this->url('auth/jwt/login')));

        $response->assertStatus(200);
        $tokens = $this->json($response);
        $this->assertSame('DPoP', $tokens['token_type']);
        $payload = (new DaycryJWTAdapter())->decode($tokens['access_token']);
        $this->assertSame(['jkt' => $key->thumbprint()], $payload['cnf']);

        $identity   = model(UserIdentityModel::class)->where('type', IdentityType::JWT_REFRESH->value)->first();
        $repository = service('jwtTokenRepository');
        $this->assertInstanceOf(SenderConstrainedRefreshTokenInterface::class, $repository);
        $this->assertSame($key->thumbprint(), $repository->refreshTokenKey($identity));
    }

    public function testRsaProofsAreAccepted(): void
    {
        $this->enable();
        $key = new DpopTestKey('RS256');

        $this->login($key->proof('POST', $this->url('auth/jwt/login')))->assertStatus(200);
    }

    public function testUnboundLoginStillWorksWhenNotRequired(): void
    {
        $this->enable();

        $this->assertSame('Bearer', $this->json($this->login())['token_type']);
    }

    public function testMissingProofFailsWhenRequired(): void
    {
        $this->enable(['required' => true]);

        $this->assertDpopError($this->login());
    }

    public function testInvalidProofsAreRejected(): void
    {
        $this->enable();
        $key = new DpopTestKey();
        $url = $this->url('auth/jwt/login');

        $this->assertDpopError($this->login($key->proof('GET', $url)), 'invalid_dpop_proof');
        $this->assertDpopError($this->login($key->proof('POST', 'https://evil.example/auth/jwt/login')));
        $this->assertDpopError($this->login($key->proof('POST', $url, null, ['iat' => time() - 3600])));
        $this->assertDpopError($this->login($key->proof('POST', $url, null, ['iat' => time() + 3600])));
        $this->assertDpopError($this->login($key->proof('POST', $url, null, ['jti' => null])));
        $this->assertDpopError($this->login($key->proof('POST', $url, null, [], ['typ' => 'JWT'])));
        $this->assertDpopError($this->login($key->proof('POST', $url, null, [], ['jwk' => $key->publicJwk + ['d' => 'AAAA']])));
        $this->assertDpopError($this->login($key->proof('POST', $url, null, [], ['jwk' => (new DpopTestKey('ES256', 'b'))->publicJwk])));
        $this->assertDpopError($this->login('not-a-jwt'));
    }

    public function testDisallowedAlgorithmIsRejected(): void
    {
        $this->enable(['algorithms' => ['ES256']]);
        $key = new DpopTestKey('RS256');

        $this->assertDpopError($this->login($key->proof('POST', $this->url('auth/jwt/login'))));
    }

    public function testReplayedProofIsRejected(): void
    {
        $this->enable();
        $proof = (new DpopTestKey())->proof('POST', $this->url('auth/jwt/login'));

        $this->login($proof)->assertStatus(200);
        $this->assertDpopError($this->login($proof));
    }

    public function testHtuIgnoresQueryAndNormalisesCase(): void
    {
        $this->enable();
        $url = strtoupper(substr($this->url('auth/jwt/login'), 0, 4)) . substr($this->url('auth/jwt/login'), 4) . '?x=1#frag';

        $this->login((new DpopTestKey())->proof('POST', $url))->assertStatus(200);
    }

    public function testServerNonceFlow(): void
    {
        $this->enable(['nonce' => true]);
        $key = new DpopTestKey();
        $url = $this->url('auth/jwt/login');

        $first = $this->login($key->proof('POST', $url));
        $this->assertDpopError($first, 'use_dpop_nonce');
        $nonce = $first->response()->getHeaderLine('DPoP-Nonce');
        $this->assertNotSame('', $nonce);

        $this->assertDpopError($this->login($key->proof('POST', $url, null, ['nonce' => 'stale'])), 'use_dpop_nonce');
        $this->login($key->proof('POST', $url, null, ['nonce' => $nonce]))->assertStatus(200);
    }

    public function testRefreshRequiresAProofFromTheBoundKey(): void
    {
        $this->enable();
        $key    = new DpopTestKey();
        $other  = new DpopTestKey('ES256', 'b');
        $tokens = $this->json($this->login($key->proof('POST', $this->url('auth/jwt/login'))));
        $url    = $this->url('auth/jwt/refresh');

        // Missing proof or another key: rejected and the token is NOT consumed.
        $this->assertDpopError($this->refresh($tokens));
        $this->assertDpopError($this->refresh($tokens, $other->proof('POST', $url)));

        $response = $this->refresh($tokens, $key->proof('POST', $url));
        $response->assertStatus(200);
        $rotated = $this->json($response);
        $this->assertSame('DPoP', $rotated['token_type']);
        $this->assertSame(['jkt' => $key->thumbprint()], (new DaycryJWTAdapter())->decode($rotated['access_token'])['cnf']);

        // The binding follows the family to the rotated token.
        $this->assertDpopError($this->refresh($rotated, $other->proof('POST', $url)));
        $this->refresh($rotated, $key->proof('POST', $url))->assertStatus(200);
    }

    public function testBoundRefreshStillNeedsTheKeyAfterDpopIsDisabled(): void
    {
        $this->enable();
        $key    = new DpopTestKey();
        $tokens = $this->json($this->login($key->proof('POST', $this->url('auth/jwt/login'))));

        $this->injectMockAttributesSecurity(['dpop' => ['enabled' => false, 'required' => false, 'algorithms' => ['ES256'], 'proofLifetime' => 300, 'nonce' => false]]);

        $this->assertDpopError($this->refresh($tokens));
        $this->refresh($tokens, $key->proof('POST', $this->url('auth/jwt/refresh')))->assertStatus(200);
    }

    public function testUnboundFamilyIsUpgradedByAProof(): void
    {
        $this->enable();
        $tokens = $this->json($this->login());
        $key    = new DpopTestKey();

        $rotated = $this->json($this->refresh($tokens, $key->proof('POST', $this->url('auth/jwt/refresh'))));
        $this->assertSame('DPoP', $rotated['token_type']);
        $this->assertDpopError($this->refresh($rotated));
    }
}
