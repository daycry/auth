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

namespace Tests\Libraries\Captcha;

use CodeIgniter\HTTP\Exceptions\HTTPException;
use Daycry\Auth\Interfaces\CaptchaVerifierInterface;
use Daycry\Auth\Libraries\Captcha\HttpCaptchaVerifier;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\FakeCaptchaHttpClient;
use Tests\Support\TestCase;

/**
 * @internal
 */
final class HttpCaptchaVerifierTest extends TestCase
{
    /**
     * @param array<string, mixed> $overrides
     */
    private function configure(string $provider, array $overrides = []): void
    {
        $this->injectMockAttributesSecurity(['captcha' => array_merge([
            'enabled'   => true,
            'provider'  => $provider,
            'siteKey'   => 'site-key',
            'secretKey' => 'secret-key',
            'timeout'   => 2,
        ], $overrides)]);
    }

    /**
     * @return array<string, mixed>
     */
    private function success(string $provider, array $extra = []): array
    {
        $payload = ['success' => true, 'hostname' => 'example.com'];
        if ($provider === 'recaptcha_v3') {
            $payload += ['score' => 0.9, 'action' => 'login'];
        }

        return array_merge($payload, $extra);
    }

    #[DataProvider('providers')]
    public function testValidTokenPassesAndPostsToTheProvider(string $provider, string $url): void
    {
        $this->configure($provider);
        $client = new FakeCaptchaHttpClient($this->success($provider));

        $result = (new HttpCaptchaVerifier($client))->verify('the-token', '203.0.113.7', 'login');

        $this->assertTrue($result->isOK(), (string) $result->reason());
        $this->assertSame($url, $client->lastUrl);
        $this->assertSame('secret-key', $client->lastOptions['form_params']['secret']);
        $this->assertSame('the-token', $client->lastOptions['form_params']['response']);
        $this->assertSame('203.0.113.7', $client->lastOptions['form_params']['remoteip']);
        $this->assertEqualsWithDelta(2.0, (float) $client->lastOptions['timeout'], PHP_FLOAT_EPSILON);
        $this->assertFalse($client->lastOptions['allow_redirects']);
        $this->assertFalse($client->lastOptions['http_errors']);
    }

    #[DataProvider('providers')]
    public function testRejectedTokenFails(string $provider): void
    {
        $this->configure($provider);
        $client = new FakeCaptchaHttpClient(['success' => false, 'error-codes' => ['invalid-input-response']]);

        $result = (new HttpCaptchaVerifier($client))->verify('bad', null, 'login');

        $this->assertFalse($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::INVALID, $result->reason());
    }

    #[DataProvider('providers')]
    public function testSuccessMustBeStrictlyTrue(string $provider): void
    {
        $this->configure($provider);

        foreach (['true', 1, '1', null] as $loose) {
            $client = new FakeCaptchaHttpClient($this->success($provider, ['success' => $loose]));
            $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

            $this->assertFalse($result->isOK(), 'success=' . var_export($loose, true) . ' must not pass');
            $this->assertSame(CaptchaVerifierInterface::INVALID, $result->reason());
        }
    }

    public function testRemoteIpIsOmittedWhenUnknown(): void
    {
        $this->configure('turnstile');
        $client = new FakeCaptchaHttpClient($this->success('turnstile'));

        (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertArrayNotHasKey('remoteip', $client->lastOptions['form_params']);
    }

    public function testHcaptchaSendsTheSiteKey(): void
    {
        $this->configure('hcaptcha');
        $client = new FakeCaptchaHttpClient($this->success('hcaptcha'));

        (new HttpCaptchaVerifier($client))->verify('token', null, 'register');

        $this->assertSame('site-key', $client->lastOptions['form_params']['sitekey']);
    }

    public function testRecaptchaV3LowScoreFails(): void
    {
        $this->configure('recaptcha_v3', ['minScore' => 0.7]);
        $client = new FakeCaptchaHttpClient($this->success('recaptcha_v3', ['score' => 0.3]));

        $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertFalse($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::LOW_SCORE, $result->reason());
    }

    public function testRecaptchaV3ScoreAtTheThresholdPasses(): void
    {
        $this->configure('recaptcha_v3', ['minScore' => 0.5]);
        $client = new FakeCaptchaHttpClient($this->success('recaptcha_v3', ['score' => 0.5]));

        $this->assertTrue((new HttpCaptchaVerifier($client))->verify('token', null, 'login')->isOK());
    }

    public function testRecaptchaV3MissingScoreFails(): void
    {
        $this->configure('recaptcha_v3');
        $payload = $this->success('recaptcha_v3');
        unset($payload['score']);

        $result = (new HttpCaptchaVerifier(new FakeCaptchaHttpClient($payload)))->verify('token', null, 'login');

        $this->assertSame(CaptchaVerifierInterface::LOW_SCORE, $result->reason());
    }

    public function testRecaptchaV3WrongActionFails(): void
    {
        $this->configure('recaptcha_v3');
        $client = new FakeCaptchaHttpClient($this->success('recaptcha_v3', ['action' => 'register']));

        $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertFalse($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::WRONG_ACTION, $result->reason());
    }

    public function testRecaptchaV3ActionIsMappedForHyphenatedForms(): void
    {
        $this->configure('recaptcha_v3');
        $client = new FakeCaptchaHttpClient($this->success('recaptcha_v3', ['action' => 'magic_link']));

        $this->assertTrue((new HttpCaptchaVerifier($client))->verify('token', null, 'magic-link')->isOK());
    }

    #[DataProvider('providers')]
    public function testHostnameMismatchFails(string $provider): void
    {
        $this->configure($provider, ['expectedHostname' => 'example.com']);
        $client = new FakeCaptchaHttpClient($this->success($provider, ['hostname' => 'evil.example.net']));

        $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertFalse($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::WRONG_HOSTNAME, $result->reason());
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function providers(): iterable
    {
        return [
            'turnstile'    => ['turnstile', 'https://challenges.cloudflare.com/turnstile/v0/siteverify'],
            'hcaptcha'     => ['hcaptcha', 'https://api.hcaptcha.com/siteverify'],
            'recaptcha v2' => ['recaptcha_v2', 'https://www.google.com/recaptcha/api/siteverify'],
            'recaptcha v3' => ['recaptcha_v3', 'https://www.google.com/recaptcha/api/siteverify'],
        ];
    }

    public function testMissingHostnameFailsWhenOneIsExpected(): void
    {
        $this->configure('turnstile', ['expectedHostname' => ['www.example.com', 'example.com']]);
        $payload = $this->success('turnstile');
        unset($payload['hostname']);

        $result = (new HttpCaptchaVerifier(new FakeCaptchaHttpClient($payload)))->verify('token', null, 'login');

        $this->assertSame(CaptchaVerifierInterface::WRONG_HOSTNAME, $result->reason());
    }

    public function testHostnameMatchIsCaseInsensitiveAndAcceptsAList(): void
    {
        $this->configure('turnstile', ['expectedHostname' => ['www.example.com', 'Example.com']]);
        $client = new FakeCaptchaHttpClient($this->success('turnstile', ['hostname' => 'EXAMPLE.com']));

        $this->assertTrue((new HttpCaptchaVerifier($client))->verify('token', null, 'login')->isOK());
    }

    public function testTimeoutFailsClosedByDefault(): void
    {
        $this->configure('turnstile');
        $client        = new FakeCaptchaHttpClient();
        $client->throw = HTTPException::forCurlError('28', 'Operation timed out');

        $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertFalse($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::UNAVAILABLE, $result->reason());
    }

    public function testTimeoutPassesOnlyWhenFailOpenIsExplicit(): void
    {
        $this->configure('turnstile', ['failOpen' => true]);
        $client        = new FakeCaptchaHttpClient();
        $client->throw = HTTPException::forCurlError('28', 'Operation timed out');

        $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertTrue($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::UNAVAILABLE, $result->reason());
    }

    public function testTruthyFailOpenThatIsNotTrueStaysClosed(): void
    {
        $this->configure('turnstile', ['failOpen' => 'yes']);
        $client        = new FakeCaptchaHttpClient();
        $client->throw = HTTPException::forCurlError('28', 'Operation timed out');

        $this->assertFalse((new HttpCaptchaVerifier($client))->verify('token', null, 'login')->isOK());
    }

    public function testProviderErrorStatusIsUnavailable(): void
    {
        $this->configure('hcaptcha');
        $client = new FakeCaptchaHttpClient(['success' => true], 500);

        $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertFalse($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::UNAVAILABLE, $result->reason());
    }

    public function testMalformedProviderPayloadIsUnavailable(): void
    {
        $this->configure('recaptcha_v2');
        $client = new FakeCaptchaHttpClient('<html>oops</html>');

        $result = (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertSame(CaptchaVerifierInterface::UNAVAILABLE, $result->reason());
    }

    public function testFailOpenNeverAcceptsAnExplicitRejection(): void
    {
        $this->configure('turnstile', ['failOpen' => true]);
        $client = new FakeCaptchaHttpClient(['success' => false]);

        $this->assertFalse((new HttpCaptchaVerifier($client))->verify('token', null, 'login')->isOK());
    }

    public function testMissingTokenFailsWithoutCallingTheProvider(): void
    {
        $this->configure('turnstile', ['failOpen' => true]);
        $client = new FakeCaptchaHttpClient();

        $result = (new HttpCaptchaVerifier($client))->verify('', null, 'login');

        $this->assertFalse($result->isOK());
        $this->assertSame(CaptchaVerifierInterface::MISSING, $result->reason());
        $this->assertSame(0, $client->calls);
    }

    public function testOversizedTokenIsRejectedWithoutCallingTheProvider(): void
    {
        $this->configure('turnstile');
        $client = new FakeCaptchaHttpClient();

        $result = (new HttpCaptchaVerifier($client))->verify(str_repeat('a', 8193), null, 'login');

        $this->assertSame(CaptchaVerifierInterface::INVALID, $result->reason());
        $this->assertSame(0, $client->calls);
    }

    public function testUnknownProviderOrMissingSecretFailsClosed(): void
    {
        $client = new FakeCaptchaHttpClient();

        $this->configure('nonsense', ['failOpen' => true]);
        $this->assertSame(CaptchaVerifierInterface::MISCONFIGURED, (new HttpCaptchaVerifier($client))->verify('token', null, 'login')->reason());

        $this->configure('turnstile', ['secretKey' => '', 'failOpen' => true]);
        $this->assertSame(CaptchaVerifierInterface::MISCONFIGURED, (new HttpCaptchaVerifier($client))->verify('token', null, 'login')->reason());

        $this->assertSame(0, $client->calls);
    }

    public function testCustomVerifyUrlIsUsed(): void
    {
        $this->configure('turnstile', ['verifyUrl' => 'https://captcha-proxy.internal/verify']);
        $client = new FakeCaptchaHttpClient($this->success('turnstile'));

        (new HttpCaptchaVerifier($client))->verify('token', null, 'login');

        $this->assertSame('https://captcha-proxy.internal/verify', $client->lastUrl);
    }

    public function testServiceIsBound(): void
    {
        $this->assertInstanceOf(HttpCaptchaVerifier::class, service('captchaVerifier'));
    }
}
