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

namespace Tests\Support\Oidc;

use CodeIgniter\Test\TestResponse;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Jose\Jws;
use Tests\Support\SelfServiceTestCase;

/**
 * Feature tests of the OpenID Connect provider endpoints.
 *
 * @internal
 */
abstract class OidcFeatureTestCase extends SelfServiceTestCase
{
    use OidcProviderTestTrait;

    protected function setUp(): void
    {
        parent::setUp();

        $this->enableOidc();
    }

    /**
     * @param array<string, string> $extra
     *
     * @return array<string, string>
     */
    protected function authorizeParams(OidcClient $client, ?string $challenge, array $extra = []): array
    {
        $params = [
            'response_type' => 'code',
            'client_id'     => (string) $client->client_id,
            'redirect_uri'  => self::OIDC_REDIRECT,
            'scope'         => 'openid profile email offline_access',
            'state'         => 'state-123',
            'nonce'         => 'nonce-456',
        ];
        if ($challenge !== null) {
            $params['code_challenge']        = $challenge;
            $params['code_challenge_method'] = 'S256';
        }

        return array_merge($params, $extra);
    }

    /**
     * GET oauth2/authorize carrying the current session.
     *
     * @param array<string, string> $params
     */
    protected function authorize(array $params): TestResponse
    {
        $this->withHeaders([]);
        $this->withSession();

        return $this->get('oauth2/authorize', $params);
    }

    /**
     * Signs the user in and runs a consent-free authorization.
     *
     * @param array{client: OidcClient, secret: string|null} $client
     * @param array<string, string>                          $extra
     *
     * @return array{code: string, verifier: string}
     */
    protected function codeFor(User $user, array $client, array $extra = []): array
    {
        [$verifier, $challenge] = $this->pkce();
        $this->signedInAs($user);
        service('oidcConsentRepository')->grant((int) $user->id, (int) $client['client']->id, ['openid', 'profile', 'email', 'offline_access']);

        $result = $this->authorize($this->authorizeParams($client['client'], $challenge, $extra));
        $result->assertRedirect();
        $query = $this->redirectQuery($result->getRedirectUrl());
        $this->assertArrayHasKey('code', $query, 'No code in ' . $result->getRedirectUrl());

        return ['code' => $query['code'], 'verifier' => $verifier];
    }

    /**
     * POST oauth2/token with client_secret_basic (or the given header).
     *
     * @param array{client: OidcClient, secret: string|null} $client
     * @param array<string, string>                          $params
     */
    protected function tokenRequest(array $client, array $params, ?string $authorization = null): TestResponse
    {
        $authorization ??= $client['secret'] === null ? null : $this->basicAuth((string) $client['client']->client_id, $client['secret']);
        $this->withHeaders($authorization === null ? [] : ['Authorization' => $authorization]);
        $this->withSession([]);

        return $this->post('oauth2/token', $params);
    }

    /**
     * @param array{client: OidcClient, secret: string|null} $client
     *
     * @return array<string, mixed>
     */
    protected function exchange(array $client, string $code, string $verifier): array
    {
        $result = $this->tokenRequest($client, [
            'grant_type'    => 'authorization_code',
            'code'          => $code,
            'redirect_uri'  => self::OIDC_REDIRECT,
            'code_verifier' => $verifier,
        ]);
        $result->assertStatus(200);

        return json_decode($result->getJSON(), true);
    }

    /**
     * @param array{client: OidcClient, secret: string|null} $client
     */
    protected function refresh(array $client, string $refreshToken, array $extra = []): TestResponse
    {
        return $this->tokenRequest($client, ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken] + $extra);
    }

    protected function userinfo(string $accessToken): TestResponse
    {
        $this->withHeaders(['Authorization' => 'Bearer ' . $accessToken]);
        $this->withSession([]);

        return $this->get('oauth2/userinfo');
    }

    /**
     * Verifies a token against the published JWKS.
     *
     * @return array{header: array<string, mixed>, payload: array<string, mixed>, key: array<string, mixed>}
     */
    protected function verifyWithJwks(string $jwt): array
    {
        $this->withHeaders([]);
        $this->withSession([]);
        $jwks = json_decode((string) $this->get('oauth2/jwks')->response()->getBody(), true);

        return Jws::verify($jwt, $jwks['keys'], ['RS256', 'ES256']);
    }
}
