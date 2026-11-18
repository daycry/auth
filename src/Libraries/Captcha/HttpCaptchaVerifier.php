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

use CodeIgniter\HTTP\CURLRequest;
use Config\Services;
use Daycry\Auth\Interfaces\CaptchaVerifierInterface;
use Daycry\Auth\Result;
use Throwable;

/**
 * Server-side verification against the provider's `siteverify` endpoint for
 * Cloudflare Turnstile, hCaptcha and Google reCAPTCHA v2/v3.
 *
 * Fails closed: `success` must be strictly `true`; reCAPTCHA v3 also needs a
 * numeric score >= `minScore` and the action bound to the form; when
 * `expectedHostname` is configured the solved hostname must match. A network
 * or provider error rejects the submission unless `failOpen` is exactly
 * `true` (an explicit provider rejection is never turned into a pass).
 */
class HttpCaptchaVerifier implements CaptchaVerifierInterface
{
    /**
     * @param CURLRequest|null $client HTTP client; null builds a fresh, non-shared one per call
     */
    public function __construct(protected ?CURLRequest $client = null)
    {
    }

    /**
     * {@inheritDoc}
     */
    public function verify(string $token, ?string $remoteIp, string $form): Result
    {
        $config   = CaptchaSettings::config();
        $provider = CaptchaSettings::provider($config['provider']);

        if ($provider === null || $config['secretKey'] === '') {
            log_message('error', 'CAPTCHA is enabled but misconfigured (unknown provider or empty secret key).');

            return $this->fail(self::MISCONFIGURED);
        }

        if ($token === '') {
            return $this->fail(self::MISSING);
        }

        if (strlen($token) > CaptchaSettings::MAX_TOKEN_LENGTH) {
            return $this->fail(self::INVALID);
        }

        $payload = ['secret' => $config['secretKey'], 'response' => $token];
        if ($remoteIp !== null && $remoteIp !== '') {
            $payload['remoteip'] = $remoteIp;
        }
        if ($config['provider'] === 'hcaptcha' && $config['siteKey'] !== '') {
            $payload['sitekey'] = $config['siteKey'];
        }

        $data = $this->siteverify($config['verifyUrl'] ?? $provider['verifyUrl'], $payload, $config['timeout']);

        if ($data === null) {
            return $this->unavailable($config['failOpen']);
        }

        return $this->evaluate($data, $config, $form);
    }

    /**
     * Applies the acceptance rules to a decoded siteverify answer.
     *
     * @param array<string, mixed>                                                                                     $data
     * @param array{provider: string, minScore: float, expectedHostname: list<string>, failOpen: bool, timeout: float} $config
     */
    protected function evaluate(array $data, array $config, string $form): Result
    {
        if (($data['success'] ?? null) !== true) {
            return $this->fail(self::INVALID);
        }

        if ($config['provider'] === 'recaptcha_v3') {
            $score = $data['score'] ?? null;
            if ((! is_int($score) && ! is_float($score)) || (float) $score < $config['minScore']) {
                return $this->fail(self::LOW_SCORE);
            }

            if (($data['action'] ?? null) !== CaptchaSettings::action($form)) {
                return $this->fail(self::WRONG_ACTION);
            }
        }

        if ($config['expectedHostname'] !== []) {
            $hostname = $data['hostname'] ?? null;
            if (! is_string($hostname) || ! in_array(strtolower($hostname), $config['expectedHostname'], true)) {
                return $this->fail(self::WRONG_HOSTNAME);
            }
        }

        return new Result(['success' => true]);
    }

    /**
     * POSTs the verification request.
     *
     * @param array<string, string> $payload
     *
     * @return array<string, mixed>|null Decoded JSON object, null on any transport or format error
     */
    protected function siteverify(string $url, array $payload, float $timeout): ?array
    {
        try {
            $response = $this->client($timeout)->post($url, [
                'form_params'     => $payload,
                'timeout'         => $timeout,
                'connect_timeout' => $timeout,
                'http_errors'     => false,
                'allow_redirects' => false,
                'headers'         => ['Accept' => 'application/json'],
            ]);
        } catch (Throwable $e) {
            log_message('warning', 'CAPTCHA verification request failed: {message}', ['message' => $e->getMessage()]);

            return null;
        }

        if ($response->getStatusCode() !== 200) {
            log_message('warning', 'CAPTCHA provider answered HTTP {status}.', ['status' => $response->getStatusCode()]);

            return null;
        }

        $body = (string) $response->getBody();
        if (strlen($body) > 65536) {
            return null;
        }

        $data = json_decode($body, true);

        return is_array($data) && ! array_is_list($data) ? $data : null;
    }

    /**
     * The HTTP client used for a verification.
     */
    protected function client(float $timeout): CURLRequest
    {
        return $this->client ?? Services::curlrequest([
            'timeout'         => $timeout,
            'connect_timeout' => $timeout,
            'http_errors'     => false,
        ], null, null, false);
    }

    /**
     * Provider unreachable / unexpected answer: rejected unless explicitly fail-open.
     */
    protected function unavailable(bool $failOpen): Result
    {
        if ($failOpen) {
            log_message('warning', 'CAPTCHA provider unavailable; accepting the submission because failOpen is enabled.');

            return new Result(['success' => true, 'reason' => self::UNAVAILABLE]);
        }

        return $this->fail(self::UNAVAILABLE);
    }

    protected function fail(string $code): Result
    {
        return new Result(['success' => false, 'reason' => $code]);
    }
}
