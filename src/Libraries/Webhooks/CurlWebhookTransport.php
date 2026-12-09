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

namespace Daycry\Auth\Libraries\Webhooks;

use Daycry\Auth\Interfaces\WebhookTransportInterface;
use RuntimeException;

/**
 * ext-curl transport: no redirects, no environment proxy (the request goes
 * straight to the vetted address), TLS verification on, response body
 * discarded, connection pinned with CURLOPT_RESOLVE.
 */
class CurlWebhookTransport implements WebhookTransportInterface
{
    /**
     * {@inheritDoc}
     */
    public function send(string $url, string $body, array $headers, ?string $pinnedIp, float $timeout, float $connectTimeout): int
    {
        if (! function_exists('curl_init')) {
            throw new RuntimeException('Webhooks need the curl extension.');
        }

        $handle = curl_init($url);
        if ($handle === false) {
            throw new RuntimeException('cURL could not be initialised.');
        }

        $lines = ['Expect:'];

        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . str_replace(["\r", "\n"], '', $value);
        }

        $options = [
            CURLOPT_POST              => true,
            CURLOPT_POSTFIELDS        => $body,
            CURLOPT_HTTPHEADER        => $lines,
            CURLOPT_FOLLOWLOCATION    => false,
            CURLOPT_PROXY             => '',
            CURLOPT_SSL_VERIFYPEER    => true,
            CURLOPT_SSL_VERIFYHOST    => 2,
            CURLOPT_TIMEOUT_MS        => max(1, (int) ($timeout * 1000)),
            CURLOPT_CONNECTTIMEOUT_MS => max(1, (int) ($connectTimeout * 1000)),
            CURLOPT_HEADER            => false,
            CURLOPT_WRITEFUNCTION     => static fn ($curl, string $chunk): int => strlen($chunk),
        ];
        $options += defined('CURLOPT_PROTOCOLS_STR')
            ? [CURLOPT_PROTOCOLS_STR => 'http,https']
            : [CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS];

        if ($pinnedIp !== null) {
            $parts = parse_url($url);
            $host  = trim((string) ($parts['host'] ?? ''), '[]');
            $port  = (int) ($parts['port'] ?? (strtolower((string) ($parts['scheme'] ?? '')) === 'https' ? 443 : 80));
            $ip    = str_contains($pinnedIp, ':') ? '[' . $pinnedIp . ']' : $pinnedIp;

            $options[CURLOPT_RESOLVE] = [$host . ':' . $port . ':' . $ip];
        }

        curl_setopt_array($handle, $options);

        if (curl_exec($handle) === false) {
            throw new RuntimeException('Webhook request failed: ' . curl_error($handle));
        }

        return curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
    }
}
