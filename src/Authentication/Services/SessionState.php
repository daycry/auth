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

namespace Daycry\Auth\Authentication\Services;

use Daycry\Auth\Interfaces\ActionInterface;
use Daycry\Auth\Services\MfaPolicy;

/**
 * Stores the authenticated identity, pending action, and lifetime markers
 * in the current CodeIgniter session.
 */
final class SessionState
{
    public const AUTHENTICATED_AT_KEY = 'auth_authenticated_at';
    public const IMPERSONATION_KEY    = 'auth_impersonation';
    private const PROOF_KEYS          = [
        self::AUTHENTICATED_AT_KEY,
        self::IMPERSONATION_KEY,
        MfaPolicy::PROOF_USER_KEY,
        MfaPolicy::PROOF_AT_KEY,
        'password_confirmed_at',
        'auth_step_up_user',
        'auth_step_up_factor',
    ];

    public function userId(): int|string|null
    {
        return $this->userInfo()['id'] ?? null;
    }

    public function setUserId(int|string|null $id): void
    {
        $info       = $this->userInfo();
        $info['id'] = $id;
        session()->set(setting('Auth.sessionConfig')['field'], $info);
    }

    public function forgetUser(): void
    {
        session()->remove(setting('Auth.sessionConfig')['field']);
    }

    /**
     * @return class-string<ActionInterface>|null
     */
    public function pendingActionClass(): ?string
    {
        return $this->userInfo()['auth_action'] ?? null;
    }

    public function pendingMessage(): string
    {
        return $this->userInfo()['auth_action_message'] ?? '';
    }

    /**
     * @param class-string<ActionInterface> $actionClass
     */
    public function setPendingAction(string $actionClass, ?string $message): void
    {
        $info                        = $this->userInfo();
        $info['auth_action']         = $actionClass;
        $info['auth_action_message'] = $message;
        session()->set(setting('Auth.sessionConfig')['field'], $info);
    }

    public function clearPendingAction(): void
    {
        $info = $this->userInfo();
        unset($info['auth_action'], $info['auth_action_message']);
        session()->set(setting('Auth.sessionConfig')['field'], $info);
    }

    public function startAuthentication(): void
    {
        $now = time();
        session()->remove([...self::PROOF_KEYS, 'auth_session_expired', 'auth_oidc']);
        session()->set([
            'auth_session_started_at' => $now,
            'auth_last_activity_at'   => $now,
        ]);
    }

    public function markAuthenticated(): void
    {
        session()->set(self::AUTHENTICATED_AT_KEY, time());
    }

    public function restoreStartTime(int $started): void
    {
        session()->set('auth_session_started_at', $started);
    }

    /**
     * A switch during impersonation updates activity and keeps the original
     * session start time.
     */
    public function switchUser(int|string|null $id): void
    {
        session()->set('auth_last_activity_at', time());
        $this->setUserId($id);
    }

    /**
     * Initializes missing legacy stamps and refreshes activity for a live session.
     */
    public function timedOut(): bool
    {
        $config   = setting('Auth.sessionConfig');
        $now      = time();
        $started  = (int) (session('auth_session_started_at') ?? $now);
        $last     = (int) (session('auth_last_activity_at') ?? $now);
        $idle     = (int) ($config['idleTimeout'] ?? 0);
        $absolute = (int) ($config['absoluteTimeout'] ?? 0);
        if (($idle > 0 && $now - $last >= $idle) || ($absolute > 0 && $now - $started >= $absolute)) {
            return true;
        }

        session()->set([
            'auth_session_started_at' => $started,
            'auth_last_activity_at'   => $now,
        ]);

        return false;
    }

    public function expire(): void
    {
        $this->forgetUser();
        session()->remove([...self::PROOF_KEYS, 'auth_session_started_at', 'auth_last_activity_at']);
        session()->set('auth_session_expired', true);
    }

    public function hasExpired(): bool
    {
        return (bool) session('auth_session_expired');
    }

    /**
     * Clears the whole session and leaves a new ID available for flash data.
     */
    public function clearAndRegenerate(): void
    {
        $session = session();

        foreach (array_keys((array) $session->get()) as $key) {
            $session->remove($key);
        }

        $session->regenerate(true);
    }

    /**
     * @return array{id?: int|string|null, auth_action?: class-string<ActionInterface>|null, auth_action_message?: string|null}
     */
    private function userInfo(): array
    {
        return session(setting('Auth.sessionConfig')['field']) ?? [];
    }
}
