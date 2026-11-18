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

namespace Daycry\Auth\Libraries\Jose;

use CodeIgniter\Cache\CacheInterface;
use CodeIgniter\HTTP\CURLRequest;
use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Interfaces\JwksProviderInterface;
use JsonException;
use Throwable;

/**
 * Fetches a JWKS over HTTPS and caches it.
 *
 * Forced refreshes (unknown `kid`) are throttled so that a flood of tokens with
 * random key ids cannot turn the application into an amplifier against the
 * issuer. Keys carrying private material or an unsupported type are dropped.
 */
class HttpJwksProvider implements JwksProviderInterface
{
    public function __construct(
        protected int $cacheTtl = 3600,
        protected int $refreshThrottle = 60,
        protected int $timeout = 5,
        protected int $maxBytes = 65536,
    ) {
    }

    public function getKeys(string $jwksUri, bool $forceRefresh = false): array
    {
        if (parse_url($jwksUri, PHP_URL_SCHEME) !== 'https' || parse_url($jwksUri, PHP_URL_HOST) === null) {
            throw JoseException::keySetUnavailable('JWKS URI must be an absolute https URL');
        }

        $cache    = $this->cache();
        $cacheKey = 'auth_jwks_' . hash('sha256', $jwksUri);
        $cached   = $cache->get($cacheKey);

        if (is_array($cached) && ! $forceRefresh) {
            return $cached;
        }

        if ($forceRefresh && is_array($cached)) {
            $throttleKey = $cacheKey . '_refresh';
            if ($cache->get($throttleKey) !== null) {
                return $cached;
            }
            $cache->save($throttleKey, 1, $this->refreshThrottle);
        }

        $keys = $this->parse($this->fetch($jwksUri));
        $cache->save($cacheKey, $keys, $this->cacheTtl);

        return $keys;
    }

    /**
     * Extracts the usable public signature keys from a JWKS document.
     *
     * @return list<array<string, mixed>>
     *
     * @throws JoseException
     */
    public function parse(string $body): array
    {
        try {
            $data = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw JoseException::keySetUnavailable('invalid JSON');
        }

        if (! is_array($data) || ! isset($data['keys']) || ! is_array($data['keys'])) {
            throw JoseException::keySetUnavailable('missing keys array');
        }

        $keys = [];

        foreach ($data['keys'] as $key) {
            if (! is_array($key)) {
                continue;
            }

            try {
                Jwk::assertPublic($key);
            } catch (JoseException) {
                continue;
            }
            $keys[] = $key;
        }

        return $keys;
    }

    /**
     * Performs the HTTP request. Override to add proxies or certificate pinning.
     *
     * @throws JoseException
     */
    protected function fetch(string $jwksUri): string
    {
        try {
            /** @var CURLRequest $client */
            $client   = service('curlrequest', ['timeout' => $this->timeout, 'http_errors' => false], null, false);
            $response = $client->get($jwksUri, ['headers' => ['Accept' => 'application/json'], 'allow_redirects' => false]);
        } catch (Throwable) {
            throw JoseException::keySetUnavailable('request failed');
        }

        if ($response->getStatusCode() !== 200) {
            throw JoseException::keySetUnavailable('unexpected HTTP status');
        }

        $body = $response->getBody();
        if (! is_string($body) || strlen($body) > $this->maxBytes) {
            throw JoseException::keySetUnavailable('response too large');
        }

        return $body;
    }

    protected function cache(): CacheInterface
    {
        return service('cache');
    }
}
