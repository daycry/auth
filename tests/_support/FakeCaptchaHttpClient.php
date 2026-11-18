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

namespace Tests\Support;

use CodeIgniter\HTTP\Response;
use CodeIgniter\HTTP\ResponseInterface;
use CodeIgniter\HTTP\URI;
use CodeIgniter\Test\Mock\MockCURLRequest;
use Config\App;
use Throwable;

/**
 * CURLRequest double for CAPTCHA siteverify calls: records the request and
 * answers with a canned payload (or throws, to simulate a timeout).
 *
 * @internal
 */
final class FakeCaptchaHttpClient extends MockCURLRequest
{
    public int $calls       = 0;
    public ?string $lastUrl = null;

    /**
     * @var array<string, mixed>
     */
    public array $lastOptions = [];

    public ?Throwable $throw = null;

    /**
     * @param array<string, mixed>|string $payload JSON payload (array) or raw HTTP output
     */
    public function __construct(array|string $payload = ['success' => true], int $status = 200)
    {
        $config = config(App::class);
        parent::__construct($config, new URI(), new Response($config), []);

        $body = is_array($payload) ? json_encode($payload, JSON_THROW_ON_ERROR) : $payload;
        $this->setOutput(sprintf("HTTP/1.1 %d Status\r\nContent-Type: application/json\r\n\r\n%s", $status, $body));
    }

    /**
     * @param array<string, mixed> $options
     */
    public function post(string $url, array $options = []): ResponseInterface
    {
        $this->calls++;
        $this->lastUrl     = $url;
        $this->lastOptions = $options;

        if ($this->throw instanceof Throwable) {
            throw $this->throw;
        }

        return parent::post($url, $options);
    }
}
