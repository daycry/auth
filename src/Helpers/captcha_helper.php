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

use Daycry\Auth\Libraries\Captcha\CaptchaSettings;

if (! function_exists('captcha_enabled')) {
    /**
     * Whether the CAPTCHA must be solved on $form
     * ('login', 'register', 'magic-link', 'password-reset' or an app form).
     */
    function captcha_enabled(string $form): bool
    {
        return CaptchaSettings::enabledFor($form);
    }
}

if (! function_exists('captcha_widget')) {
    /**
     * Renders the provider widget (script + container, or the reCAPTCHA v3
     * hidden field) for $form. Place it inside the <form> element. Returns an
     * empty string when the CAPTCHA is not required for that form.
     *
     * The partial is the `captcha` key of Config\Auth::$views.
     */
    function captcha_widget(string $form): string
    {
        if (! CaptchaSettings::enabledFor($form)) {
            return '';
        }

        $views = setting('Auth.views');
        $view  = is_array($views) && isset($views['captcha']) ? (string) $views['captcha'] : CaptchaSettings::DEFAULT_VIEW;

        return view($view, CaptchaSettings::widgetData($form), ['saveData' => false]);
    }
}
