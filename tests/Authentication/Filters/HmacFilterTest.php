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

use CodeIgniter\Config\Factories;
use CodeIgniter\Config\Services;
use CodeIgniter\Test\DatabaseTestTrait;
use CodeIgniter\Test\FeatureTestTrait;
use CodeIgniter\Test\Mock\MockCache;
use Daycry\Auth\Authentication\Authenticators\HmacSha256;
use Daycry\Auth\Entities\HmacToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;

/**
 * `auth:hmac`, `chain` and `token-scope` with HMAC-signed requests.
 *
 * @internal
 */
final class HmacFilterTest extends DatabaseTestCase
{
    use DatabaseTestTrait;
    use FeatureTestTrait;

    private User $user;
    private HmacToken $key;

    protected function setUp(): void
    {
        $_SESSION = [];
        Services::reset(true);
        helper('test');

        parent::setUp();

        Services::injectMock('cache', new MockCache());

        $routes = service('routes');
        $routes->post('hmac-only', static fn (): string => 'Hello ' . auth()->user()->username, ['filter' => 'auth:hmac']);
        $routes->get('hmac-scoped', static fn (): string => 'Scoped', ['filter' => ['auth:hmac', 'token-scope:orders.read']]);
        $routes->get('hmac-forbidden', static fn (): string => 'Nope', ['filter' => ['auth:hmac', 'token-scope:orders.write']]);
        $routes->get('chained', static fn (): string => 'Chained ' . auth()->user()->username, ['filter' => 'chain']);
        $routes->get('login', static fn (): string => 'login', ['as' => 'login']);
        Services::injectMock('routes', $routes);

        $this->user = fake(UserModel::class, ['username' => 'apiclient']);
        $this->key  = $this->user->generateHmacToken('ci', ['orders.read']);
    }

    protected function tearDown(): void
    {
        service('superglobals')->setServer('REQUEST_URI', '/');

        parent::tearDown();
    }

    /**
     * @return array<string, string>
     */
    private function signedHeaders(string $method, string $target, string $body = ''): array
    {
        $timestamp = (string) time();
        $nonce     = bin2hex(random_bytes(12));
        $signature = Base64Url::encode(hash_hmac(
            'sha256',
            HmacSha256::canonicalRequest($method, $target, $timestamp, $nonce, $body),
            $this->key->raw_secret,
            true,
        ));

        service('superglobals')->setServer('REQUEST_URI', $target);

        return [
            'Authorization'              => 'HMAC-SHA256 ' . $this->key->keyId() . ':' . $signature,
            HmacSha256::TIMESTAMP_HEADER => $timestamp,
            HmacSha256::NONCE_HEADER     => $nonce,
            'Accept'                     => 'application/json',
        ];
    }

    public function testSignedRequestPassesTheAuthFilter(): void
    {
        $body   = '{"order":42}';
        $result = $this->withHeaders($this->signedHeaders('POST', '/hmac-only', $body))
            ->withBody($body)
            ->post('hmac-only');

        $result->assertStatus(200);
        $result->assertSee('Hello apiclient');
    }

    public function testUnsignedRequestIsRefused(): void
    {
        $result = $this->withHeaders(['Accept' => 'application/json'])->post('hmac-only');

        $result->assertStatus(401);
    }

    public function testTamperedBodyIsRefusedByTheFilter(): void
    {
        $result = $this->withHeaders($this->signedHeaders('POST', '/hmac-only', '{"order":42}'))
            ->withBody('{"order":43}')
            ->post('hmac-only');

        $result->assertStatus(401);
        $this->assertSame(lang('AuthFactors.hmacInvalidSignature'), json_decode($result->getJSON(), true)['message']);
    }

    public function testScopeFilterHonoursTheKeyScopes(): void
    {
        $this->withHeaders($this->signedHeaders('GET', '/hmac-scoped'))->get('hmac-scoped')->assertStatus(200);

        Services::reset(true);
        Services::injectMock('cache', new MockCache());
        $routes = service('routes');
        $routes->get('hmac-forbidden', static fn (): string => 'Nope', ['filter' => ['auth:hmac', 'token-scope:orders.write']]);
        $routes->get('login', static fn (): string => 'login', ['as' => 'login']);
        Services::injectMock('routes', $routes);

        $result = $this->withHeaders($this->signedHeaders('GET', '/hmac-forbidden'))->get('hmac-forbidden');
        $this->assertNotSame(200, $result->response()->getStatusCode());
        $result->assertDontSee('Nope');
    }

    public function testChainFilterAcceptsHmacWhenListed(): void
    {
        $this->injectMockAttributes(['authenticationChain' => ['session', 'hmac']]);
        Factories::injectMock('config', 'Auth', config('Auth'));

        $result = $this->withHeaders($this->signedHeaders('GET', '/chained'))->get('chained');

        $result->assertStatus(200);
        $result->assertSee('Chained apiclient');
    }

    public function testChainFilterIgnoresHmacWhenNotListed(): void
    {
        $result = $this->withHeaders($this->signedHeaders('GET', '/chained'))->get('chained');

        $result->assertDontSee('Chained apiclient');
    }
}
