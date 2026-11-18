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

namespace Daycry\Auth\Filters;

use CodeIgniter\Events\Events;
use CodeIgniter\Filters\FilterInterface;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Interfaces\CaptchaVerifierInterface;
use Daycry\Auth\Libraries\Captcha\CaptchaSettings;
use Daycry\Auth\Result;

/**
 * Requires a valid CAPTCHA token on form submissions.
 *
 * Usage: `captcha:<form>` (e.g. `captcha:login`). Auth::routes() attaches it
 * automatically to the configured built-in forms; apply it yourself to any
 * other POST route (`captcha:contact`). Only POST requests are checked and
 * nothing happens while `AuthSecurity::$captcha['enabled']` is false.
 *
 * The token is read from the provider's standard field
 * (`cf-turnstile-response`, `h-captcha-response`, `g-recaptcha-response`),
 * then from a generic `captcha_token` body field (form or JSON) and finally
 * from the `X-Captcha-Token` header.
 *
 * Failures redirect back (HTML) with a translated error and the old input
 * minus any password field, or answer `422` with an error `code` (JSON).
 */
class CaptchaFilter implements FilterInterface
{
    /**
     * @param list<string>|null $arguments [0] = form name (default 'default')
     */
    public function before(RequestInterface $request, $arguments = null): ?ResponseInterface
    {
        if (! $request instanceof IncomingRequest || strtoupper($request->getMethod()) !== 'POST') {
            return null;
        }

        $form = is_array($arguments) && isset($arguments[0]) && $arguments[0] !== '' ? (string) $arguments[0] : 'default';

        if (! CaptchaSettings::enabledFor($form)) {
            return null;
        }

        $token = $this->extractToken($request);

        $result = $token === ''
            ? new Result(['success' => false, 'reason' => CaptchaVerifierInterface::MISSING])
            : $this->verifier()->verify($token, $request->getIPAddress(), $form);

        if ($result->isOK()) {
            return null;
        }

        $reason = (string) $result->reason();

        Events::trigger('captcha-failed', $form, $reason);

        return $this->deny($request, $reason);
    }

    /**
     * Reads the submitted token. Only scalar strings are accepted.
     */
    protected function extractToken(IncomingRequest $request): string
    {
        $fields = array_unique([
            CaptchaSettings::tokenField(CaptchaSettings::config()['provider']),
            CaptchaSettings::GENERIC_FIELD,
        ]);

        $body = $this->jsonBody($request);

        foreach ($fields as $field) {
            $value = $body[$field] ?? $request->getPost($field);
            if (is_string($value) && trim($value) !== '') {
                return trim($value);
            }
        }

        return trim($request->getHeaderLine(CaptchaSettings::GENERIC_HEADER));
    }

    /**
     * The decoded JSON object body of a JSON request ([] otherwise).
     *
     * @return array<string, mixed>
     */
    protected function jsonBody(IncomingRequest $request): array
    {
        if (! $request->is('json')) {
            return [];
        }

        $data = json_decode((string) $request->getBody(), true);

        return is_array($data) && ! array_is_list($data) ? $data : [];
    }

    protected function verifier(): CaptchaVerifierInterface
    {
        return service('captchaVerifier');
    }

    /**
     * Builds the rejection: JSON 422 with an error code, or a redirect back
     * to the form with a flash error and the non-secret old input.
     */
    protected function deny(IncomingRequest $request, string $reason): ResponseInterface
    {
        [$code, $message] = match ($reason) {
            CaptchaVerifierInterface::MISSING     => ['captcha_required', lang('AuthCompliance.captchaRequired')],
            CaptchaVerifierInterface::UNAVAILABLE => ['captcha_unavailable', lang('AuthCompliance.captchaUnavailable')],
            default                               => ['captcha_invalid', lang('AuthCompliance.captchaFailed')],
        };

        if ($this->expectsJson($request)) {
            return service('response')->setStatusCode(422)
                ->setHeader('Cache-Control', 'no-store')
                ->setJSON([
                    'status'  => 'error',
                    'code'    => $code,
                    'message' => $message,
                    'token'   => ['name' => csrf_token(), 'hash' => csrf_hash()],
                ]);
        }

        session()->setFlashdata('_ci_old_input', [
            'get'  => $request->getGet() ?? [],
            'post' => $this->safeOldInput((array) ($request->getPost() ?? [])),
        ]);

        // Built-in forms are shown on the same path they post to; for an
        // application form go back to the page that rendered it.
        $path     = trim($request->getPath(), '/');
        $redirect = in_array($path, CaptchaSettings::FORM_ROUTES, true)
            ? redirect()->to(site_url($path))
            : redirect()->back();

        return $redirect->with('error', $message);
    }

    /**
     * Drops secrets (passwords, CAPTCHA tokens, CSRF hash) from the input
     * flashed back for `old()`.
     *
     * @param array<array-key, mixed> $post
     *
     * @return array<array-key, mixed>
     */
    protected function safeOldInput(array $post): array
    {
        $tokenFields   = array_column(CaptchaSettings::PROVIDERS, 'field');
        $tokenFields[] = CaptchaSettings::GENERIC_FIELD;
        $tokenFields[] = csrf_token();

        return array_filter(
            $post,
            static fn ($value, $key): bool => ! in_array((string) $key, $tokenFields, true)
                && ! str_contains(strtolower((string) $key), 'password'),
            ARRAY_FILTER_USE_BOTH,
        );
    }

    protected function expectsJson(IncomingRequest $request): bool
    {
        return $request->is('json')
            || $request->isAJAX()
            || str_contains(strtolower($request->getHeaderLine('Accept')), 'application/json');
    }

    /**
     * @param list<string>|null $arguments
     */
    public function after(RequestInterface $request, ResponseInterface $response, $arguments = null): ?ResponseInterface
    {
        return null;
    }
}
