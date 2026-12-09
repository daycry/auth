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

namespace Tests\Libraries\Dpop;

use Daycry\Auth\Exceptions\DpopException;
use Daycry\Auth\Libraries\Dpop\DpopProofValidator;
use Tests\Support\DpopTestKey;
use Tests\Support\TestCase;

/**
 * @internal
 */
final class DpopProofValidatorTest extends TestCase
{
    public function testUrlNormalisation(): void
    {
        $validator = new DpopProofValidator();

        $this->assertSame('https://api.example.com/a/b', $validator->normalizeUrl('HTTPS://API.Example.COM:443/a/b?q=1#f'));
        $this->assertSame('http://example.com:8080/', $validator->normalizeUrl('http://example.com:8080'));
        $this->assertSame('http://example.com/', $validator->normalizeUrl('http://example.com:80/'));
        $this->assertNull($validator->normalizeUrl('ftp://example.com/'));
        $this->assertNull($validator->normalizeUrl('/relative'));
    }

    public function testReturnsTheThumbprintAndRejectsMultipleProofs(): void
    {
        $key   = new DpopTestKey();
        $proof = $key->proof('POST', 'https://api.example.com/token');

        $this->assertSame($key->thumbprint(), (new DpopProofValidator())->validate($proof, 'post', 'https://api.example.com/token'));

        $this->expectException(DpopException::class);
        (new DpopProofValidator())->validate($proof . ', ' . $key->proof('POST', 'https://api.example.com/token'), 'POST', 'https://api.example.com/token');
    }

    public function testAthIsRequiredWhenAnAccessTokenIsPresented(): void
    {
        $key = new DpopTestKey();

        try {
            (new DpopProofValidator())->validate($key->proof('GET', 'https://api.example.com/r'), 'GET', 'https://api.example.com/r', 'access');
            $this->fail('A proof without ath was accepted.');
        } catch (DpopException $e) {
            $this->assertSame(DpopException::INVALID_PROOF, $e->error);
        }

        $this->assertSame($key->thumbprint(), (new DpopProofValidator())->validate($key->proof('GET', 'https://api.example.com/r', 'access'), 'GET', 'https://api.example.com/r', 'access'));
    }
}
