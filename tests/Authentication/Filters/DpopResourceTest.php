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

namespace Tests\Authentication\Filters;

use CodeIgniter\Test\TestResponse;
use Config\Services;
use Daycry\Auth\Authentication\JWT\Adapters\DaycryJWTAdapter;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Filters\AuthFilter;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DpopTestKey;
use Tests\Support\FilterTestCase;

/**
 * T-12: DPoP-bound JWT access tokens at a protected resource.
 *
 * @internal
 */
final class DpopResourceTest extends FilterTestCase
{
    protected string $alias       = 'auth';
    protected string $classname   = AuthFilter::class;
    protected string $routeFilter = 'auth:jwt';
    private User $user;
    private DpopTestKey $key;

    protected function setUp(): void
    {
        Services::reset(true);

        parent::setUp();

        $_SESSION   = [];
        $this->user = fake(UserModel::class);
        $this->key  = new DpopTestKey();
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

    private function token(?string $jkt = null): string
    {
        $payload = ['uid' => $this->user->id, 'tv' => 0, 'mfa' => false];
        if ($jkt !== null) {
            $payload['cnf'] = ['jkt' => $jkt];
        }

        return (new DaycryJWTAdapter())->encode($payload);
    }

    private function hit(string $authorization, ?string $proof = null): TestResponse
    {
        // Each HTTP request runs in a fresh process in production: drop the
        // shared authenticator (it keeps its request) and response.
        Services::injectMock('auth', service('auth', false));
        Services::injectMock('response', service('response', null, false));

        $headers = ['Authorization' => $authorization];
        if ($proof !== null) {
            $headers['DPoP'] = $proof;
        }

        return $this->withHeaders($headers)->get('protected-route');
    }

    private function assertChallenge(TestResponse $response, string $error): void
    {
        $response->assertStatus(401);
        $this->assertStringContainsString('DPoP error="' . $error . '"', $response->response()->getHeaderLine('WWW-Authenticate'));
    }

    public function testBoundTokenWithValidProofIsAccepted(): void
    {
        $this->enable();
        $token = $this->token($this->key->thumbprint());

        $response = $this->hit('DPoP ' . $token, $this->key->proof('GET', site_url('protected-route'), $token));

        $response->assertStatus(200);
        $this->assertSame($this->user->id, auth('jwt')->id());
    }

    public function testBoundTokenPresentedAsBearerFails(): void
    {
        $this->enable();
        $token = $this->token($this->key->thumbprint());

        $this->assertChallenge($this->hit('Bearer ' . $token, $this->key->proof('GET', site_url('protected-route'), $token)), 'invalid_token');
    }

    public function testBoundTokenStaysBoundWhenDpopIsDisabled(): void
    {
        $token = $this->token($this->key->thumbprint());

        $this->hit('Bearer ' . $token)->assertStatus(401);
    }

    public function testMissingOrMismatchedProofsFail(): void
    {
        $this->enable();
        $token = $this->token($this->key->thumbprint());
        $url   = site_url('protected-route');

        $this->assertChallenge($this->hit('DPoP ' . $token), 'invalid_dpop_proof');
        $this->assertChallenge($this->hit('DPoP ' . $token, $this->key->proof('GET', $url, 'another-token')), 'invalid_dpop_proof');
        $this->assertChallenge($this->hit('DPoP ' . $token, $this->key->proof('GET', $url)), 'invalid_dpop_proof');
        $this->assertChallenge($this->hit('DPoP ' . $token, $this->key->proof('POST', $url, $token)), 'invalid_dpop_proof');
        $this->assertChallenge($this->hit('DPoP ' . $token, $this->key->proof('GET', site_url('other-route'), $token)), 'invalid_dpop_proof');
        $this->assertChallenge($this->hit('DPoP ' . $token, $this->key->proof('GET', $url, $token, ['iat' => time() - 3600])), 'invalid_dpop_proof');
        $other = new DpopTestKey('ES256', 'b');
        $this->assertChallenge($this->hit('DPoP ' . $token, $other->proof('GET', $url, $token)), 'invalid_dpop_proof');
    }

    public function testReplayedProofFails(): void
    {
        $this->enable();
        $token = $this->token($this->key->thumbprint());
        $proof = $this->key->proof('GET', site_url('protected-route'), $token);

        $this->hit('DPoP ' . $token, $proof)->assertStatus(200);
        $this->assertChallenge($this->hit('DPoP ' . $token, $proof), 'invalid_dpop_proof');
    }

    public function testUnboundTokenWithDpopSchemeFails(): void
    {
        $this->enable();
        $token = $this->token();

        $this->assertChallenge($this->hit('DPoP ' . $token, $this->key->proof('GET', site_url('protected-route'), $token)), 'invalid_token');
    }

    public function testUnboundBearerTokenDependsOnRequired(): void
    {
        $this->hit('Bearer ' . $this->token())->assertStatus(200);

        $this->enable();
        $this->hit('Bearer ' . $this->token())->assertStatus(200);

        $this->enable(['required' => true]);
        $this->assertChallenge($this->hit('Bearer ' . $this->token()), 'invalid_token');
    }

    public function testNonceIsRequestedAtTheResource(): void
    {
        $this->enable(['nonce' => true]);
        $token = $this->token($this->key->thumbprint());
        $url   = site_url('protected-route');

        $first = $this->hit('DPoP ' . $token, $this->key->proof('GET', $url, $token));
        $this->assertChallenge($first, 'use_dpop_nonce');
        $nonce = $first->response()->getHeaderLine('DPoP-Nonce');
        $this->assertNotSame('', $nonce);

        $this->hit('DPoP ' . $token, $this->key->proof('GET', $url, $token, ['nonce' => $nonce]))->assertStatus(200);
    }
}
