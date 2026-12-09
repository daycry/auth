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

use DateTimeInterface;
use Daycry\Auth\Config\AuthWebhooks;
use Daycry\Auth\Entities\AccessToken;
use Daycry\Auth\Models\UserModel;
use Throwable;

/**
 * Maps library events to webhook types and secret-free `data` payloads.
 *
 * Users are referenced by UUID; personal data and IP addresses are added only
 * when `AuthWebhooks::$includePersonalData` / `$includeIpAddress` allow it.
 */
final class WebhookPayloads
{
    /**
     * Library event => webhook type.
     */
    public const EVENTS = [
        'login'                   => 'user.login',
        'logout'                  => 'user.logout',
        'register'                => 'user.registered',
        'failedLogin'             => 'login.failed',
        'magicLogin'              => 'login.magic_link',
        'suspicious-login'        => 'login.suspicious',
        'user-banned'             => 'user.banned',
        'user-unbanned'           => 'user.unbanned',
        'user-locked'             => 'user.locked',
        'two-factor-verified'     => 'mfa.verified',
        'two-factor-failed'       => 'mfa.failed',
        'access-token-created'    => 'access_token.created',
        'access-token-revoked'    => 'access_token.revoked',
        'oauth-login'             => 'oauth.login',
        'oauth-unlinked'          => 'oauth.unlinked',
        'password-changed'        => 'password.changed',
        'passwordReset'           => 'password.reset',
        'email-changed'           => 'email.changed',
        'account-deleted'         => 'user.deleted',
        'remember-me-theft'       => 'session.remember_me_theft',
        'oidc-backchannel-logout' => 'oidc.backchannel_logout',
    ];

    /**
     * Event listener entry point: never throws.
     *
     * @param list<mixed> $args Arguments of the library event.
     */
    public static function handle(string $event, array $args): void
    {
        try {
            $dispatcher = service('webhookDispatcher');
            if (! isset(self::EVENTS[$event]) || ! $dispatcher->isEnabled()) {
                return;
            }

            $dispatcher->dispatch(self::EVENTS[$event], self::data($event, $args));
        } catch (Throwable $e) {
            log_message('warning', 'Webhook listener for {event} failed: {message}', ['event' => $event, 'message' => $e->getMessage()]);
        }
    }

    /**
     * Secret-free data for a library event.
     *
     * @param list<mixed> $args
     *
     * @return array<string, mixed>
     */
    public static function data(string $event, array $args): array
    {
        $config   = config(AuthWebhooks::class);
        $personal = $config->includePersonalData;
        $first    = $args[0] ?? null;

        return match ($event) {
            'failedLogin'                          => self::failedLogin(is_array($first) ? $first : [], $personal),
            'account-deleted', 'remember-me-theft' => ['user' => self::userById($first, $personal)],
            'suspicious-login'                     => array_filter([
                'user'       => self::user($first, $personal),
                'flags'      => is_array($args[1] ?? null) ? array_values($args[1]) : [],
                'ip_address' => $config->includeIpAddress && is_string($args[2] ?? null) ? $args[2] : null,
                'user_agent' => $personal && is_string($args[3] ?? null) ? $args[3] : null,
            ], static fn ($value): bool => $value !== null),
            'user-banned' => array_filter([
                'user'   => self::user($first, $personal),
                'reason' => is_string($args[1] ?? null) ? $args[1] : null,
            ], static fn ($value): bool => $value !== null),
            'user-locked' => [
                'user'         => self::user($first, $personal),
                'locked_until' => self::date($args[1] ?? null),
            ],
            'two-factor-verified', 'two-factor-failed' => [
                'user'   => self::user($first, $personal),
                'method' => is_string($args[1] ?? null) ? $args[1] : null,
            ],
            'access-token-created' => [
                'user'  => self::user($first, $personal),
                'token' => self::token($args[1] ?? null),
            ],
            'access-token-revoked' => ($args[1] ?? null) === null
                ? ['user' => self::user($first, $personal), 'scope' => 'all']
                : ['user' => self::user($first, $personal), 'token' => self::token($args[1])],
            'oauth-login', 'oauth-unlinked' => [
                'user'     => self::user($first, $personal),
                'provider' => is_string($args[1] ?? null) ? $args[1] : null,
            ],
            'oidc-backchannel-logout' => [
                'user'     => self::user($first, $personal),
                'provider' => is_string($args[1] ?? null) ? $args[1] : null,
                'by_sid'   => (bool) ($args[2] ?? false),
            ],
            default => ['user' => self::user($first, $personal)],
        };
    }

    /**
     * `{id: uuid}` (+ username / email with personal data).
     *
     * @return array<string, string|null>|null
     */
    public static function user(mixed $user, bool $personal): ?array
    {
        if (! is_object($user)) {
            return null;
        }

        $uuid = $user->uuid ?? null;
        $ref  = ['id' => is_string($uuid) && $uuid !== '' ? $uuid : null];

        if ($personal) {
            $ref['username'] = is_string($user->username ?? null) ? $user->username : null;
            $ref['email']    = is_string($user->email ?? null) ? $user->email : null;
        }

        return $ref;
    }

    /**
     * Looks a user up by numeric id (events that only carry the id).
     *
     * @return array<string, string|null>|null
     */
    private static function userById(mixed $id, bool $personal): ?array
    {
        if (! is_int($id) && ! (is_string($id) && ctype_digit($id))) {
            return null;
        }

        $provider = auth()->getProvider();
        $user     = $provider instanceof UserModel ? $provider->withDeleted()->find($id) : $provider->findById($id);

        return self::user($user, $personal);
    }

    /**
     * Token reference without any secret material.
     *
     * @return array<string, mixed>|null
     */
    private static function token(mixed $token): ?array
    {
        if (! $token instanceof AccessToken) {
            return null;
        }

        $scopes = is_array($token->scopes) ? array_values(array_filter($token->scopes, is_string(...))) : [];

        return ['id' => $token->id === null ? null : (int) $token->id, 'name' => (string) $token->name, 'scopes' => $scopes];
    }

    /**
     * @param array<string, mixed> $credentials
     *
     * @return array<string, string>
     */
    private static function failedLogin(array $credentials, bool $personal): array
    {
        $method = match (true) {
            array_key_exists('magicCode', $credentials)      => 'magic_code',
            array_key_exists('magicLinkToken', $credentials) => 'magic_link',
            default                                          => 'password',
        };

        $data = ['method' => $method];

        if ($personal) {
            foreach (['email', 'username'] as $field) {
                if (is_string($credentials[$field] ?? null) && $credentials[$field] !== '') {
                    $data['identifier'] = $credentials[$field];

                    break;
                }
            }
        }

        return $data;
    }

    private static function date(mixed $value): ?string
    {
        if ($value instanceof DateTimeInterface) {
            return $value->format(DATE_ATOM);
        }

        return is_string($value) && $value !== '' ? $value : null;
    }
}
