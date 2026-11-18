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

namespace Tests\Helpers;

use CodeIgniter\Test\FeatureTestTrait;
use Config\Services;
use Daycry\Auth\Auth;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class CaptchaHelperTest extends DatabaseTestCase
{
    use FeatureTestTrait;

    protected function setUp(): void
    {
        parent::setUp();

        helper('captcha');
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function configure(array $overrides = []): void
    {
        $this->injectMockAttributesSecurity(['captcha' => array_merge([
            'enabled'   => true,
            'provider'  => 'turnstile',
            'siteKey'   => 'public-site-key',
            'secretKey' => 'very-secret-key',
        ], $overrides)]);
    }

    public function testDisabledRendersNothing(): void
    {
        $this->assertFalse(captcha_enabled('login'));
        $this->assertSame('', captcha_widget('login'));
    }

    public function testFormOutsideTheConfiguredListRendersNothing(): void
    {
        $this->configure(['forms' => ['register']]);

        $this->assertSame('', captcha_widget('login'));
        $this->assertNotSame('', captcha_widget('register'));
    }

    public function testTurnstileWidgetNeverLeaksTheSecret(): void
    {
        $this->configure();

        $html = captcha_widget('magic-link');

        $this->assertStringContainsString('https://challenges.cloudflare.com/turnstile/v0/api.js', $html);
        $this->assertStringContainsString('class="cf-turnstile"', $html);
        $this->assertStringContainsString('data-sitekey="public-site-key"', $html);
        $this->assertStringContainsString('data-action="magic_link"', $html);
        $this->assertStringNotContainsString('very-secret-key', $html);
    }

    public function testHcaptchaAndRecaptchaV2Widgets(): void
    {
        $this->configure(['provider' => 'hcaptcha']);
        $this->assertStringContainsString('class="h-captcha"', captcha_widget('login'));
        $this->assertStringContainsString('https://js.hcaptcha.com/1/api.js', captcha_widget('login'));

        $this->configure(['provider' => 'recaptcha_v2']);
        $this->assertStringContainsString('class="g-recaptcha"', captcha_widget('login'));
    }

    public function testRecaptchaV3RendersAHiddenFieldAndTheBoundAction(): void
    {
        $this->configure(['provider' => 'recaptcha_v3', 'siteKey' => 'v3"key']);

        $html = captcha_widget('password-reset');

        $this->assertStringContainsString('name="g-recaptcha-response"', $html);
        $this->assertStringContainsString('api.js?render=v3%22key', $html);
        $this->assertStringContainsString('"password_reset"', $html);
        $this->assertStringContainsString('"v3\u0022key"', $html, 'the site key is JSON-escaped in the inline script');
        $this->assertStringNotContainsString('very-secret-key', $html);
    }

    public function testBundledFormsIncludeTheWidgetOnlyWhenEnabled(): void
    {
        $routes = service('routes');
        $routes->resetRoutes();
        (new Auth(config('Auth')))->routes($routes);
        Services::injectMock('routes', $routes);

        foreach (['login', 'register', 'login/magic-link', 'password-reset'] as $path) {
            $this->get($path)->assertDontSee('cf-turnstile');
        }

        $this->configure();

        foreach (['login', 'register', 'login/magic-link', 'password-reset'] as $path) {
            $this->get($path)->assertSee('data-sitekey="public-site-key"');
        }
    }
}
