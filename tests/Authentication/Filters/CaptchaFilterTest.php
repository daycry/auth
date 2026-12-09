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

use ArrayObject;
use CodeIgniter\Events\Events;
use CodeIgniter\Router\RouteCollection;
use CodeIgniter\Test\FeatureTestTrait;
use Config\Services;
use Daycry\Auth\Auth;
use Daycry\Auth\Interfaces\CaptchaVerifierInterface;
use Tests\Support\DatabaseTestCase;
use Tests\Support\FakeCaptchaVerifier;

/**
 * @internal
 */
final class CaptchaFilterTest extends DatabaseTestCase
{
    use FeatureTestTrait;

    private FakeCaptchaVerifier $verifier;

    protected function tearDown(): void
    {
        Events::removeAllListeners('captcha-failed');

        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $captcha
     * @param array<string, mixed> $routeConfig
     */
    private function boot(array $captcha = [], bool $verifierPasses = true, string $reason = CaptchaVerifierInterface::INVALID, array $routeConfig = []): RouteCollection
    {
        $this->injectMockAttributesSecurity(['captcha' => array_merge([
            'enabled'   => true,
            'provider'  => 'turnstile',
            'siteKey'   => 'site-key',
            'secretKey' => 'secret-key',
        ], $captcha)]);

        $this->verifier = new FakeCaptchaVerifier($verifierPasses, $reason);
        Services::injectMock('captchaVerifier', $this->verifier);

        $routes = service('routes');
        $routes->resetRoutes();
        (new Auth(config('Auth')))->routes($routes, $routeConfig);
        $routes->post('contact', static fn (): string => 'contact sent', ['filter' => 'captcha:contact']);
        Services::injectMock('routes', $routes);

        return $routes;
    }

    public function testDisabledAttachesNoFilterAndLeavesFormsUntouched(): void
    {
        $routes = $this->boot(['enabled' => false]);

        foreach (['login', 'register', 'login/magic-link', 'password-reset'] as $path) {
            foreach ($routes->getFiltersForRoute($path, 'POST') as $filter) {
                $this->assertStringStartsNotWith('captcha', $filter, $path);
            }
        }

        $result = $this->post('login', ['email' => 'nobody@example.com', 'password' => 'whatever-123']);
        $result->assertRedirectTo(config('Auth')->loginRoute());
        $this->assertNotSame(lang('AuthCompliance.captchaRequired'), session('error'));
        $this->assertSame([], $this->verifier->calls);
    }

    public function testEnabledAttachesTheFilterToConfiguredFormsOnly(): void
    {
        $routes = $this->boot(['forms' => ['login', 'magic-link']]);

        $this->assertSame(['rates:auth', 'captcha:login'], $routes->getFiltersForRoute('login', 'POST'));
        $this->assertContains('captcha:magic-link', $routes->getFiltersForRoute('login/magic-link', 'POST'));
        $this->assertNotContains('captcha:login', $routes->getFiltersForRoute('login', 'GET'));
        $this->assertNotContains('captcha:magic-link', $routes->getFiltersForRoute('login/magic-link/code', 'POST'));
        $this->assertNotContains('captcha:register', $routes->getFiltersForRoute('register', 'POST'));
        $this->assertNotContains('captcha:password-reset', $routes->getFiltersForRoute('password-reset', 'POST'));
    }

    public function testCaptchaSurvivesAThrottleOptOut(): void
    {
        $routes = $this->boot([], true, CaptchaVerifierInterface::INVALID, ['routeFilters' => ['login' => false]]);

        $this->assertSame(['captcha:login'], $routes->getFiltersForRoute('login', 'POST'));
        $this->assertSame(['rates:auth', 'captcha:register'], $routes->getFiltersForRoute('register', 'POST'));
    }

    public function testMissingTokenRedirectsBackWithoutPasswordInOldInput(): void
    {
        $this->boot();

        $result = $this->post('login', ['email' => 'member@example.com', 'password' => 'Secret-Pass-1']);

        $result->assertRedirectTo(site_url('login'));
        $this->assertSame(lang('AuthCompliance.captchaRequired'), session('error'));
        $old = session('_ci_old_input');
        $this->assertSame('member@example.com', $old['post']['email']);
        $this->assertArrayNotHasKey('password', $old['post']);
        $this->assertSame([], $this->verifier->calls, 'a missing token never reaches the provider');
    }

    public function testRejectedTokenRedirectsBack(): void
    {
        $this->boot([], false);

        $result = $this->post('register', ['email' => 'new@example.com', 'cf-turnstile-response' => 'bad-token']);

        $result->assertRedirectTo(site_url('register'));
        $this->assertSame(lang('AuthCompliance.captchaFailed'), session('error'));
        $this->assertArrayNotHasKey('cf-turnstile-response', session('_ci_old_input')['post']);
        $this->dontSeeInDatabase($this->tables['identities'], ['secret' => 'new@example.com']);
    }

    public function testValidProviderTokenReachesTheController(): void
    {
        $this->boot();

        $result = $this->post('login', ['email' => 'nobody@example.com', 'password' => 'whatever-123', 'cf-turnstile-response' => 'good-token']);

        $result->assertRedirectTo(config('Auth')->loginRoute());
        $this->assertSame(lang('Auth.badAttempt'), session('error'));
        $this->assertCount(1, $this->verifier->calls);
        $this->assertSame('good-token', $this->verifier->calls[0]['token']);
        $this->assertSame('login', $this->verifier->calls[0]['form']);
        $this->assertSame('0.0.0.0', $this->verifier->calls[0]['ip']);
    }

    public function testProviderSpecificFieldFollowsTheProvider(): void
    {
        $this->boot(['provider' => 'hcaptcha']);

        $this->post('login', ['email' => 'a@example.com', 'password' => 'x-123456', 'h-captcha-response' => 'hc-token']);

        $this->assertSame('hc-token', $this->verifier->calls[0]['token']);
    }

    public function testJsonClientsUseTheGenericFieldAndGet422(): void
    {
        $this->boot([], false);

        $result = $this->withBodyFormat('json')->post('login', ['email' => 'a@example.com', 'password' => 'x-123456', 'captcha_token' => 'json-token']);

        $result->assertStatus(422);
        $json = json_decode($result->getJSON(), true);
        $this->assertSame('error', $json['status']);
        $this->assertSame('captcha_invalid', $json['code']);
        $this->assertArrayHasKey('token', $json);
        $this->assertSame('json-token', $this->verifier->calls[0]['token']);
    }

    public function testJsonMissingTokenUsesTheRequiredCode(): void
    {
        $this->boot();

        $result = $this->withHeaders(['Accept' => 'application/json'])->post('login', ['email' => 'a@example.com']);

        $result->assertStatus(422);
        $this->assertSame('captcha_required', json_decode($result->getJSON(), true)['code']);
    }

    public function testProviderOutageUsesTheUnavailableCode(): void
    {
        $this->boot([], false, CaptchaVerifierInterface::UNAVAILABLE);

        $result = $this->withHeaders(['Accept' => 'application/json'])->post('login', ['captcha_token' => 't']);

        $this->assertSame('captcha_unavailable', json_decode($result->getJSON(), true)['code']);
    }

    public function testHeaderTokenIsAccepted(): void
    {
        $this->boot();

        $this->withHeaders(['X-Captcha-Token' => 'header-token'])->post('login', ['email' => 'a@example.com', 'password' => 'x-123456']);

        $this->assertSame('header-token', $this->verifier->calls[0]['token']);
    }

    public function testNonStringTokensAreIgnored(): void
    {
        $this->boot();

        $result = $this->withBodyFormat('json')->post('login', ['captcha_token' => ['array'], 'cf-turnstile-response' => 42]);

        $result->assertStatus(422);
        $this->assertSame([], $this->verifier->calls);
    }

    public function testGetRequestsAreNeverChecked(): void
    {
        $this->boot();

        $result = $this->get('login');

        $result->assertStatus(200);
        $this->assertSame([], $this->verifier->calls);
    }

    public function testUnlistedFormIsNotChecked(): void
    {
        $this->boot(['forms' => ['register']]);

        $this->post('login', ['email' => 'nobody@example.com', 'password' => 'whatever-123']);

        $this->assertSame(lang('Auth.badAttempt'), session('error'));
        $this->assertSame([], $this->verifier->calls);
    }

    public function testApplicationFormsAreProtectedWhenEnabled(): void
    {
        $this->boot(['forms' => []]);

        $blocked = $this->post('contact', ['message' => 'hi']);
        $blocked->assertRedirect();
        $this->assertSame(lang('AuthCompliance.captchaRequired'), session('error'));

        $passed = $this->post('contact', ['message' => 'hi', 'captcha_token' => 'ok']);
        $passed->assertSee('contact sent');
        $this->assertSame('contact', $this->verifier->calls[0]['form']);
    }

    public function testFailureFiresAnEventWithoutTheToken(): void
    {
        $this->boot([], false, CaptchaVerifierInterface::LOW_SCORE);
        $captured = new ArrayObject();
        Events::on('captcha-failed', static function (mixed ...$args) use ($captured): void {
            $captured->exchangeArray($args);
        });

        $this->post('login', ['cf-turnstile-response' => 'secret-token']);

        $this->assertSame(['login', CaptchaVerifierInterface::LOW_SCORE], iterator_to_array($captured));
    }
}
