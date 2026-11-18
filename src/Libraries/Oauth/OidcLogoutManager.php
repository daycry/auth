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

namespace Daycry\Auth\Libraries\Oauth;

use CodeIgniter\Events\Events;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Interfaces\OidcLogoutManagerInterface;
use Daycry\Auth\Libraries\Jose\Jws;
use Daycry\Auth\Models\DeviceSessionModel;
use Daycry\Auth\Models\OidcSessionModel;
use Daycry\Auth\Models\RememberModel;
use RuntimeException;
use Throwable;

/**
 * OpenID Connect logout for the OAuth client.
 *
 * Per-provider options in `Config\AuthOAuth::$providers[<alias>]`:
 *  - `backchannelLogout` (bool) with `issuer`, `clientId` and `jwksUri`;
 *  - `endSessionEndpoint` (https URL) and optional `postLogoutRedirectUri`
 *    for RP-initiated logout;
 *  - `logoutTokenAlgorithms` (default: every asymmetric JWS algorithm) and
 *    `logoutTokenMaxAge` (seconds, default 300).
 */
class OidcLogoutManager implements OidcLogoutManagerInterface
{
    /**
     * Browser-session key holding the provider marker.
     */
    public const SESSION_KEY = 'auth_oidc';

    /**
     * Required member of the `events` claim.
     */
    public const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * Clock skew tolerated on `iat` / `exp`, in seconds.
     */
    protected int $leeway = 60;

    /**
     * {@inheritDoc}
     */
    public function registerLogin(User $user, string $provider, string $sub, ?string $sid, ?string $idToken): void
    {
        $config      = $this->providerConfig($provider);
        $backchannel = ! empty($config['backchannelLogout']);
        $endSession  = is_string($config['endSessionEndpoint'] ?? null) && $config['endSessionEndpoint'] !== '';

        session()->remove(self::SESSION_KEY);

        if (! $backchannel && ! $endSession) {
            return;
        }

        $marker = ['provider' => $provider];

        if ($endSession && is_string($idToken) && $idToken !== '' && strlen($idToken) <= 16384) {
            $marker['id_token'] = $idToken;
        }

        if ($backchannel) {
            if ($sub === '' || strlen($sub) > 255 || ($sid !== null && strlen($sid) > 255)) {
                throw new RuntimeException('The OIDC subject or session id is empty or too long.');
            }

            $key    = bin2hex(random_bytes(32));
            $device = session('auth_device_session');
            $saved  = $this->model()->insert([
                'user_id'             => $user->id,
                'provider'            => $provider,
                'sub'                 => $sub,
                'sid'                 => $sid === '' ? null : $sid,
                'session_key'         => hash('sha256', $key),
                'device_session_uuid' => is_string($device) && $device !== '' ? $device : null,
                'created_at'          => Time::now()->format('Y-m-d H:i:s'),
            ]);
            if ($saved === false) {
                throw new DatabaseException('The OIDC session could not be recorded.');
            }

            $marker['key'] = $key;
        }

        session()->set(self::SESSION_KEY, $marker);
    }

    /**
     * {@inheritDoc}
     *
     * Fails closed: a session carrying a marker whose row cannot be read is
     * treated as logged out.
     */
    public function isCurrentSessionActive(): bool
    {
        $marker = session(self::SESSION_KEY);

        if (! is_array($marker) || ! is_string($marker['key'] ?? null) || $marker['key'] === '') {
            return true;
        }

        try {
            $row = $this->model()->findByKey($marker['key']);
        } catch (Throwable $e) {
            log_message('error', 'OIDC session lookup failed: {message}', ['message' => $e->getMessage()]);

            return false;
        }

        if ($row === null || $row['logged_out_at'] !== null) {
            session()->remove(self::SESSION_KEY);

            return false;
        }

        return true;
    }

    /**
     * Marks the current browser session's row as ended (local logout).
     */
    public function forgetCurrentSession(): void
    {
        $marker = session(self::SESSION_KEY);

        if (is_array($marker) && is_string($marker['key'] ?? null)) {
            try {
                $row = $this->model()->findByKey($marker['key']);
                if ($row !== null) {
                    $this->model()->terminate([(int) $row['id']]);
                }
            } catch (Throwable $e) {
                log_message('warning', 'OIDC session could not be closed: {message}', ['message' => $e->getMessage()]);
            }
        }

        session()->remove(self::SESSION_KEY);
    }

    /**
     * {@inheritDoc}
     */
    public function validateLogoutToken(string $provider, string $logoutToken): array
    {
        $config = $this->providerConfig($provider);
        if (empty($config['backchannelLogout'])) {
            throw JoseException::invalidClaims('back-channel logout is not enabled for this provider');
        }

        $issuer   = $config['issuer'] ?? null;
        $clientId = $config['clientId'] ?? null;
        $jwksUri  = $config['jwksUri'] ?? null;
        if (! is_string($issuer) || $issuer === '' || ! is_string($clientId) || $clientId === '' || ! is_string($jwksUri) || $jwksUri === '') {
            throw JoseException::invalidClaims('provider is missing issuer, clientId or jwksUri');
        }

        $typ = Jws::decode($logoutToken)['header']['typ'] ?? null;
        if ($typ !== null && (! is_string($typ) || ! in_array(strtolower($typ), ['jwt', 'logout+jwt'], true))) {
            throw JoseException::unsupported('typ');
        }

        $algorithms = array_values(array_intersect(
            array_map(strval(...), (array) ($config['logoutTokenAlgorithms'] ?? array_keys(Jws::ALGORITHMS))),
            array_keys(Jws::ALGORITHMS),
        ));
        $claims = Jws::verifyWithProvider($logoutToken, $jwksUri, service('jwksProvider'), $algorithms)['payload'];

        if (! is_string($claims['iss'] ?? null) || ! hash_equals($issuer, $claims['iss'])) {
            throw JoseException::invalidClaims('iss');
        }
        if (! Jws::audienceContains($claims, $clientId)) {
            throw JoseException::invalidClaims('aud');
        }
        if (! is_int($claims['iat'] ?? null)) {
            throw JoseException::invalidClaims('iat is missing');
        }
        Jws::validateTimeClaims($claims, $this->leeway, null, false);

        $maxAge = max(1, (int) ($config['logoutTokenMaxAge'] ?? 300));
        if ($claims['iat'] < time() - $maxAge - $this->leeway) {
            throw JoseException::invalidClaims('iat too old');
        }
        if (array_key_exists('nonce', $claims)) {
            throw JoseException::invalidClaims('nonce is forbidden');
        }

        $events = $claims['events'] ?? null;
        if (! is_array($events) || ! array_key_exists(self::LOGOUT_EVENT, $events) || ! is_array($events[self::LOGOUT_EVENT])) {
            throw JoseException::invalidClaims('events');
        }

        $sub = $this->optionalString($claims, 'sub');
        $sid = $this->optionalString($claims, 'sid');
        if ($sub === null && $sid === null) {
            throw JoseException::invalidClaims('sub or sid is required');
        }

        $jti = $claims['jti'] ?? null;
        if (! is_string($jti) || $jti === '' || strlen($jti) > 256) {
            throw JoseException::invalidClaims('jti');
        }
        $this->consumeJti($provider, $issuer, $jti, $maxAge + 2 * $this->leeway);

        return ['sub' => $sub, 'sid' => $sid];
    }

    /**
     * {@inheritDoc}
     *
     * With a `sid` only that provider session ends. Without one, every
     * session of the subject ends: its OIDC sessions, every tracked device
     * session and every remember-me token of the linked local user.
     */
    public function terminate(string $provider, ?string $sub, ?string $sid): int
    {
        $rows    = $this->model()->findActive($provider, $sub, $sid);
        $userIds = array_map(static fn (array $row): int => (int) $row['user_id'], $rows);
        $devices = array_values(array_filter(array_column($rows, 'device_session_uuid'), static fn ($uuid): bool => is_string($uuid) && $uuid !== ''));

        $this->model()->terminate(array_map(static fn (array $row): int => (int) $row['id'], $rows));

        if ($devices !== []) {
            $this->deviceModel()->whereIn('uuid', $devices)->where('logged_out_at')
                ->set('logged_out_at', Time::now()->format('Y-m-d H:i:s'))->update();
        }

        if ($sid === null && $sub !== null) {
            $identity = service('oauthTokenRepository')->findByProviderAndSocialId($provider, $sub);
            if ($identity !== null) {
                $userIds[] = (int) $identity->user_id;
            }
        }

        foreach (array_unique($userIds) as $userId) {
            $user = auth()->getProvider()->findById($userId);
            if (! $user instanceof User) {
                continue;
            }

            if ($sid === null) {
                $this->deviceModel()->terminateAllForUser($user);
                $this->rememberModel()->purgeRememberTokens($user);
            }

            Events::trigger('oidc-backchannel-logout', $user, $provider, $sid !== null);
        }

        return count($rows);
    }

    /**
     * {@inheritDoc}
     */
    public function endSessionRedirect(): ?array
    {
        $marker = session(self::SESSION_KEY);
        if (! is_array($marker) || ! is_string($marker['provider'] ?? null)) {
            return null;
        }

        $config   = $this->providerConfig($marker['provider']);
        $endpoint = $config['endSessionEndpoint'] ?? null;
        if (! is_string($endpoint) || ! str_starts_with(strtolower($endpoint), 'https://')) {
            return null;
        }

        $state  = bin2hex(random_bytes(16));
        $params = [];
        if (is_string($marker['id_token'] ?? null)) {
            $params['id_token_hint'] = $marker['id_token'];
        }
        if (is_string($config['clientId'] ?? null) && $config['clientId'] !== '') {
            $params['client_id'] = $config['clientId'];
        }
        if (is_string($config['postLogoutRedirectUri'] ?? null) && $config['postLogoutRedirectUri'] !== '') {
            $params['post_logout_redirect_uri'] = $config['postLogoutRedirectUri'];
        }
        $params['state'] = $state;

        return [
            'url'   => $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . http_build_query($params, '', '&', PHP_QUERY_RFC3986),
            'state' => $state,
        ];
    }

    /**
     * Single use of a logout-token `jti` per provider and issuer.
     *
     * @throws JoseException On replay.
     */
    protected function consumeJti(string $provider, string $issuer, string $jti, int $ttl): void
    {
        $cache = service('cache');
        $key   = 'auth_oidc_bcl_' . hash('sha256', $provider . '|' . $issuer . '|' . $jti);

        if ($cache->get($key) !== null) {
            throw JoseException::invalidClaims('replayed jti');
        }

        $cache->save($key, 1, $ttl);
    }

    /**
     * Configuration of a provider alias (empty when unknown).
     *
     * @return array<string, mixed>
     */
    protected function providerConfig(string $provider): array
    {
        $config = config('AuthOAuth')->providers[$provider] ?? [];

        return is_array($config) ? $config : [];
    }

    /**
     * OIDC session storage.
     */
    protected function model(): OidcSessionModel
    {
        /** @var OidcSessionModel */
        return model(OidcSessionModel::class);
    }

    /**
     * Device-session storage.
     */
    protected function deviceModel(): DeviceSessionModel
    {
        /** @var DeviceSessionModel */
        return model(DeviceSessionModel::class);
    }

    /**
     * Remember-me storage.
     */
    protected function rememberModel(): RememberModel
    {
        /** @var RememberModel */
        return model(RememberModel::class);
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function optionalString(array $claims, string $name): ?string
    {
        if (! array_key_exists($name, $claims)) {
            return null;
        }
        if (! is_string($claims[$name]) || $claims[$name] === '' || strlen($claims[$name]) > 255) {
            throw JoseException::invalidClaims($name);
        }

        return $claims[$name];
    }
}
