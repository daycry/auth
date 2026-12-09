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

namespace Tests\Authentication\Authenticators;

use CodeIgniter\Config\Services;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\Test\Mock\MockCache;
use CodeIgniter\Test\Mock\MockEvents;
use Daycry\Auth\Authentication\Authenticators\HmacSha256;
use Daycry\Auth\Entities\HmacToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Models\LoginModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class HmacSha256AuthenticatorTest extends DatabaseTestCase
{
    private User $user;
    private HmacToken $key;

    protected function setUp(): void
    {
        parent::setUp();

        Services::injectMock('events', new MockEvents());
        Services::injectMock('cache', new MockCache());

        $this->user = fake(UserModel::class, ['username' => 'signer']);
        $this->key  = $this->user->generateHmacToken('ci', ['orders.read']);
    }

    /**
     * Builds a request and signs it with $secret unless $authorization is given.
     *
     * @param array<string, string> $headers Extra/overriding headers
     */
    private function request(
        string $method = 'POST',
        string $target = '/api/orders?b=2&a=1',
        string $body = '{"x":1}',
        array $headers = [],
        ?string $signMethod = null,
        ?string $signTarget = null,
        ?string $signBody = null,
        ?string $secret = null,
        ?string $keyId = null,
    ): IncomingRequest {
        $timestamp = $headers[HmacSha256::TIMESTAMP_HEADER] ?? (string) time();
        $nonce     = $headers[HmacSha256::NONCE_HEADER] ?? bin2hex(random_bytes(12));

        $canonical = HmacSha256::canonicalRequest($signMethod ?? $method, $signTarget ?? $target, $timestamp, $nonce, $signBody ?? $body);
        $signature = Base64Url::encode(hash_hmac('sha256', $canonical, $secret ?? $this->key->raw_secret, true));

        /** @var IncomingRequest $request */
        $request = service('incomingrequest', null, false);
        $request = $request->withMethod($method);
        $request->setBody($body);
        $request->setGlobal('server', ['REQUEST_URI' => $target]);
        $request->setHeader('Authorization', 'HMAC-SHA256 ' . ($keyId ?? $this->key->keyId()) . ':' . $signature);
        $request->setHeader(HmacSha256::TIMESTAMP_HEADER, $timestamp);
        $request->setHeader(HmacSha256::NONCE_HEADER, $nonce);

        foreach ($headers as $name => $value) {
            $request->setHeader($name, $value);
        }

        return $request;
    }

    private function authenticator(IncomingRequest $request): HmacSha256
    {
        return new HmacSha256(model(UserModel::class), $request, model(UserIdentityModel::class), model(LoginModel::class));
    }

    private function assertRejected(IncomingRequest $request): void
    {
        $result = $this->authenticator($request)->attempt();

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('AuthFactors.hmacInvalidSignature'), $result->reason());
    }

    public function testKeyIsReturnedOnceAndStoredEncrypted(): void
    {
        $this->assertMatchesRegularExpression('/\Ahk_[0-9a-f]{32}\z/', $this->key->keyId());
        $this->assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $this->key->raw_secret);

        $row = $this->grabFromDatabase($this->tables['identities'], 'secret2', ['secret' => $this->key->keyId()]);
        $this->assertStringNotContainsString($this->key->raw_secret, (string) $row);
        $this->assertSame($this->key->raw_secret, service('hmacTokenRepository')->decryptSecret($this->user->getHmacToken($this->key->keyId())));
        $this->assertNull($this->user->getHmacToken($this->key->keyId())->raw_secret);
        $this->assertCount(1, $this->user->hmacTokens());
    }

    public function testValidSignedRequestAuthenticates(): void
    {
        $auth   = $this->authenticator($this->request());
        $result = $auth->attempt();

        $this->assertTrue($result->isOK(), (string) $result->reason());
        $this->assertSame($this->user->id, $auth->getUser()->id);
        $this->assertTrue($auth->getUser()->hmacTokenCan('orders.read'));
        $this->assertTrue($auth->getUser()->hmacTokenCant('orders.write'));
        $this->assertSame($this->key->keyId(), $auth->getUser()->currentHmacToken()->keyId());
        $this->assertNotNull(model(UserIdentityModel::class)->where('secret', $this->key->keyId())->first()->last_used_at);
    }

    public function testQueryOrderAndEncodingAreCanonical(): void
    {
        $this->assertSame('/api/a%20b?a=1&b=%2B&b=2', HmacSha256::canonicalTarget('/api/a b?b=2&b=+&a=1'));
        $this->assertSame('/', HmacSha256::canonicalTarget(''));

        $request = $this->request(target: '/api/orders?b=2&a=1', signTarget: '/api/orders?a=1&b=2');
        $this->assertTrue($this->authenticator($request)->attempt()->isOK());
    }

    public function testTamperedBodyIsRejected(): void
    {
        $this->assertRejected($this->request(signBody: '{"x":2}'));
    }

    public function testTamperedPathIsRejected(): void
    {
        $this->assertRejected($this->request(signTarget: '/api/other?a=1&b=2'));
    }

    public function testTamperedQueryIsRejected(): void
    {
        $this->assertRejected($this->request(signTarget: '/api/orders?a=1&b=3'));
    }

    public function testTamperedMethodIsRejected(): void
    {
        $this->assertRejected($this->request(signMethod: 'GET'));
    }

    public function testWrongSecretIsRejected(): void
    {
        $this->assertRejected($this->request(secret: str_repeat('a', 64)));
    }

    public function testSkewedTimestampIsRejected(): void
    {
        $this->assertRejected($this->request(headers: [HmacSha256::TIMESTAMP_HEADER => (string) (time() - 301)]));
        $this->assertRejected($this->request(headers: [HmacSha256::TIMESTAMP_HEADER => (string) (time() + 301)]));
        $this->assertRejected($this->request(headers: [HmacSha256::TIMESTAMP_HEADER => 'yesterday']));
    }

    public function testToleranceIsConfigurable(): void
    {
        $this->injectMockAttributesSecurity(['hmacTimestampTolerance' => 600]);

        $this->assertTrue($this->authenticator($this->request(headers: [HmacSha256::TIMESTAMP_HEADER => (string) (time() - 500)]))->attempt()->isOK());
    }

    public function testReplayedNonceIsRejected(): void
    {
        $nonce = 'nonce-' . bin2hex(random_bytes(8));

        $this->assertTrue($this->authenticator($this->request(headers: [HmacSha256::NONCE_HEADER => $nonce]))->attempt()->isOK());
        $this->assertRejected($this->request(headers: [HmacSha256::NONCE_HEADER => $nonce]));
    }

    public function testMalformedNonceIsRejected(): void
    {
        $this->assertRejected($this->request(headers: [HmacSha256::NONCE_HEADER => 'short']));
        $this->assertRejected($this->request(headers: [HmacSha256::NONCE_HEADER => str_repeat('n', 129)]));
        $this->assertRejected($this->request(headers: [HmacSha256::NONCE_HEADER => 'has spaces in it ok?']));
    }

    public function testAnUnsignedRequestDoesNotBurnTheNonce(): void
    {
        $nonce = 'nonce-' . bin2hex(random_bytes(8));

        $this->assertRejected($this->request(headers: [HmacSha256::NONCE_HEADER => $nonce], secret: str_repeat('b', 64)));
        $this->assertTrue($this->authenticator($this->request(headers: [HmacSha256::NONCE_HEADER => $nonce]))->attempt()->isOK());
    }

    public function testFailsClosedWithoutAPersistentCache(): void
    {
        $cache = $this->createMock(MockCache::class);
        $cache->method('get')->willReturn(null);
        Services::injectMock('cache', $cache);

        $this->assertRejected($this->request());
    }

    public function testRevokedKeyIsRejected(): void
    {
        $this->user->revokeHmacToken($this->key->keyId());

        $this->assertRejected($this->request());
        $this->assertSame([], $this->user->hmacTokens());
    }

    public function testRevokeAllRevokesEveryKey(): void
    {
        $other = $this->user->generateHmacToken('second');
        $this->user->revokeAllHmacTokens();

        $this->assertRejected($this->request());
        $this->assertRejected($this->request(secret: $other->raw_secret, keyId: $other->keyId()));
    }

    public function testUnknownKeyIsRejected(): void
    {
        $this->assertRejected($this->request(keyId: 'hk_' . str_repeat('0', 32)));
    }

    public function testBannedUserIsRejected(): void
    {
        $this->user->ban('no');

        $result = $this->authenticator($this->request())->attempt();

        $this->assertFalse($result->isOK());
    }

    public function testOversizedBodyIsRejected(): void
    {
        $this->injectMockAttributesSecurity(['hmacMaxBodySize' => 4]);

        $this->assertRejected($this->request(body: '12345'));
    }

    public function testMissingOrForeignAuthorizationHeader(): void
    {
        /** @var IncomingRequest $request */
        $request = service('incomingrequest', null, false);
        $request->setHeader('Authorization', 'Bearer abc');

        $result = $this->authenticator($request)->attempt();
        $this->assertFalse($result->isOK());

        $malformed = $this->request();
        $malformed->setHeader('Authorization', 'HMAC-SHA256 ' . $this->key->keyId() . ':not-base64!');
        $this->assertRejected($malformed);
    }

    public function testLoginLogStoresAKeyFingerprintOnly(): void
    {
        $this->authenticator($this->request())->attempt();

        $identifier = (string) $this->grabFromDatabase($this->tables['logins'], 'identifier', ['id_type' => 'hmac']);
        $this->assertSame(hash('sha256', $this->key->keyId()), $identifier);
    }

    public function testEventsAndAuditCarryNoSecret(): void
    {
        $this->seeInDatabase($this->tables['audit_logs'], ['user_id' => $this->user->id, 'event_type' => 'token.hmac_created']);
        $metadata = (string) $this->grabFromDatabase($this->tables['audit_logs'], 'metadata', ['event_type' => 'token.hmac_created']);
        $this->assertStringNotContainsString($this->key->raw_secret, $metadata);
    }

    public function testWorksWithAnAuthenticatorHeaderMapWithoutHmac(): void
    {
        // Applications that published Config\Auth before this release.
        $this->injectMockAttributes(['authenticatorHeader' => ['access_token' => 'X-API-KEY', 'jwt' => 'Authorization']]);

        /** @var IncomingRequest $request */
        $request = service('incomingrequest', null, false);
        $result  = $this->authenticator($request)->attempt();

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.noToken', ['Authorization']), $result->reason());
        $this->assertTrue($this->authenticator($this->request())->attempt()->isOK());
    }

    public function testSecretsSurviveEncryptionKeyRotation(): void
    {
        $this->assertSame(1, service('hmacTokenRepository')->reencryptSecrets());
        $this->assertTrue($this->authenticator($this->request())->attempt()->isOK());
    }
}
