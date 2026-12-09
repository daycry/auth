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

namespace Daycry\Auth\Libraries\Captcha;

/**
 * Reads and normalises `AuthSecurity::$captcha` and describes the supported
 * providers. Shared by the verifier, the `captcha` filter, the route
 * registration and the view helper so they never disagree.
 */
class CaptchaSettings
{
    /**
     * Built-in forms that can be protected through `AuthSecurity::$captcha['forms']`.
     */
    public const FORMS = ['login', 'register', 'magic-link', 'password-reset'];

    /**
     * Route group => POST path of the form submission protected for that form.
     */
    public const FORM_ROUTES = [
        'login'          => 'login',
        'register'       => 'register',
        'magic-link'     => 'login/magic-link',
        'password-reset' => 'password-reset',
    ];

    /**
     * Generic body field / header accepted from JSON and custom clients.
     */
    public const GENERIC_FIELD = 'captcha_token';

    public const GENERIC_HEADER = 'X-Captcha-Token';

    /**
     * Longest token accepted (provider tokens are ~2 KB at most).
     */
    public const MAX_TOKEN_LENGTH = 8192;

    /**
     * Default partial used by captcha_widget().
     */
    public const DEFAULT_VIEW = '\Daycry\Auth\Views\_captcha';

    /**
     * Supported providers.
     *
     * @var array<string, array{field: string, verifyUrl: string, script: string, widgetClass: string|null}>
     */
    public const PROVIDERS = [
        'turnstile' => [
            'field'       => 'cf-turnstile-response',
            'verifyUrl'   => 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
            'script'      => 'https://challenges.cloudflare.com/turnstile/v0/api.js',
            'widgetClass' => 'cf-turnstile',
        ],
        'hcaptcha' => [
            'field'       => 'h-captcha-response',
            'verifyUrl'   => 'https://api.hcaptcha.com/siteverify',
            'script'      => 'https://js.hcaptcha.com/1/api.js',
            'widgetClass' => 'h-captcha',
        ],
        'recaptcha_v2' => [
            'field'       => 'g-recaptcha-response',
            'verifyUrl'   => 'https://www.google.com/recaptcha/api/siteverify',
            'script'      => 'https://www.google.com/recaptcha/api.js',
            'widgetClass' => 'g-recaptcha',
        ],
        'recaptcha_v3' => [
            'field'       => 'g-recaptcha-response',
            'verifyUrl'   => 'https://www.google.com/recaptcha/api/siteverify',
            'script'      => 'https://www.google.com/recaptcha/api.js',
            'widgetClass' => null,
        ],
    ];

    /**
     * The configuration merged over safe defaults.
     *
     * @return array{enabled: bool, provider: string, siteKey: string, secretKey: string, minScore: float, forms: list<string>, timeout: float, failOpen: bool, expectedHostname: list<string>, verifyUrl: string|null}
     */
    public static function config(): array
    {
        $raw = setting('AuthSecurity.captcha');
        $raw = is_array($raw) ? $raw : [];

        $hostnames = $raw['expectedHostname'] ?? null;
        $hostnames = array_values(array_filter(
            array_map(static fn ($host): string => strtolower(trim((string) $host)), (array) $hostnames),
            static fn (string $host): bool => $host !== '',
        ));

        $forms = array_values(array_filter((array) ($raw['forms'] ?? self::FORMS), is_string(...)));

        $timeout = (float) ($raw['timeout'] ?? 3.0);

        return [
            'enabled'          => (bool) ($raw['enabled'] ?? false),
            'provider'         => strtolower(trim((string) ($raw['provider'] ?? 'turnstile'))),
            'siteKey'          => trim((string) ($raw['siteKey'] ?? '')),
            'secretKey'        => trim((string) ($raw['secretKey'] ?? '')),
            'minScore'         => (float) ($raw['minScore'] ?? 0.5),
            'forms'            => $forms,
            'timeout'          => $timeout > 0 ? min($timeout, 30.0) : 3.0,
            'failOpen'         => ($raw['failOpen'] ?? false) === true,
            'expectedHostname' => $hostnames,
            'verifyUrl'        => isset($raw['verifyUrl']) && is_string($raw['verifyUrl']) && $raw['verifyUrl'] !== '' ? $raw['verifyUrl'] : null,
        ];
    }

    /**
     * Whether the CAPTCHA feature is switched on.
     */
    public static function enabled(): bool
    {
        return self::config()['enabled'];
    }

    /**
     * Whether $form must carry a valid CAPTCHA token.
     *
     * Built-in forms are protected only when listed in `forms`; any other
     * (application-defined) form name is protected whenever the feature is on,
     * because the application attached the filter explicitly.
     */
    public static function enabledFor(string $form): bool
    {
        $config = self::config();

        if (! $config['enabled']) {
            return false;
        }

        return ! in_array($form, self::FORMS, true) || in_array($form, $config['forms'], true);
    }

    /**
     * Route group => POST path for every built-in form protected right now.
     *
     * @return array<string, string>
     */
    public static function protectedRoutes(): array
    {
        $config = self::config();

        if (! $config['enabled']) {
            return [];
        }

        return array_intersect_key(self::FORM_ROUTES, array_flip($config['forms']));
    }

    /**
     * Provider metadata, or null for an unknown provider.
     *
     * @return array{field: string, verifyUrl: string, script: string, widgetClass: string|null}|null
     */
    public static function provider(string $name): ?array
    {
        return self::PROVIDERS[$name] ?? null;
    }

    /**
     * The standard POST field the provider's widget fills in.
     */
    public static function tokenField(string $provider): string
    {
        return self::provider($provider)['field'] ?? self::GENERIC_FIELD;
    }

    /**
     * The action name bound to a form (reCAPTCHA v3 / Turnstile accept only
     * letters, digits, `_` and `/`): `magic-link` becomes `magic_link`.
     */
    public static function action(string $form): string
    {
        $action = preg_replace('/[^A-Za-z0-9_]/', '_', $form) ?? '';

        return substr($action === '' ? 'submit' : $action, 0, 32);
    }

    /**
     * Data for the widget partial. Never contains the secret key.
     *
     * @return array{form: string, provider: string, siteKey: string, field: string, action: string, script: string, widgetClass: string|null}
     */
    public static function widgetData(string $form): array
    {
        $config   = self::config();
        $provider = self::provider($config['provider']) ?? self::PROVIDERS['turnstile'];
        $script   = $provider['script'];

        if ($config['provider'] === 'recaptcha_v3') {
            $script .= '?render=' . rawurlencode($config['siteKey']);
        }

        return [
            'form'        => $form,
            'provider'    => $config['provider'],
            'siteKey'     => $config['siteKey'],
            'field'       => $provider['field'],
            'action'      => self::action($form),
            'script'      => $script,
            'widgetClass' => $provider['widgetClass'],
        ];
    }
}
