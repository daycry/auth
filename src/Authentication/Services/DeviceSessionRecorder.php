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

use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\DeviceSessionModel;
use Throwable;

/**
 * Handles creation and termination of device session records.
 *
 * Extracted from Session authenticator to isolate device-tracking
 * concerns from the core authentication flow.
 *
 * DB failures here are logged but **never** propagate — device tracking
 * is a non-critical feature and must not break login/logout.
 */
class DeviceSessionRecorder
{
    /**
     * PHP-session key holding the uuid of the current device-session row.
     */
    public const SESSION_KEY = 'auth_device_session';

    /**
     * Creates a device session record for the given user.
     *
     * Silently returns if there is no active PHP session (e.g. in testing).
     */
    public function recordSession(User $user, string $ipAddress): void
    {
        $sessionId = $this->currentSessionId();

        // No active session (e.g. testing environment without a real session)
        if ($sessionId === '') {
            return;
        }

        try {
            /** @var DeviceSessionModel $deviceSessionModel */
            $deviceSessionModel = model(DeviceSessionModel::class);

            // Enforce per-user concurrent session limit (terminates oldest excess
            // sessions before creating the new one). 0 = unlimited.
            $limit = (int) (setting('Auth.maxConcurrentSessions') ?? 0);

            if ($limit > 0) {
                $deviceSessionModel->enforceConcurrentSessionLimit($user, $limit);
            }

            /** @var IncomingRequest $incomingRequest */
            $incomingRequest = service('request');
            $userAgent       = (string) $incomingRequest->getUserAgent();

            session()->remove(self::SESSION_KEY);

            $deviceSession = $deviceSessionModel->createSession(
                $user,
                $sessionId,
                $ipAddress,
                $userAgent !== '' ? $userAgent : null,
            );

            // Bind by uuid: the PHP session id changes on every periodic
            // regeneration, which would otherwise detach a revoked row.
            if (is_string($deviceSession->uuid ?? null) && $deviceSession->uuid !== '') {
                session()->set(self::SESSION_KEY, $deviceSession->uuid);
            }
        } catch (Throwable $e) {
            log_message('error', 'DeviceSessionRecorder::recordSession failed: {message}', [
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * Returns whether the current PHP session still maps to an active device
     * session.
     *
     * Returns false only when the current session was terminated (revoked
     * remotely or evicted by the concurrent-session limit). Returns true when
     * there is no active PHP session, no matching row, or a tracking error
     * occurs — auth must never break because of device tracking.
     */
    public function isCurrentSessionActive(): bool
    {
        $sessionId = $this->currentSessionId();

        if ($sessionId === '') {
            return true;
        }

        try {
            /** @var DeviceSessionModel $deviceSessionModel */
            $deviceSessionModel = model(DeviceSessionModel::class);

            $uuid = session(self::SESSION_KEY);
            if (is_string($uuid) && $uuid !== '') {
                // A bound row that is gone was terminated and purged.
                $row = $deviceSessionModel->where('uuid', $uuid)->first();

                return $row !== null && empty($row->logged_out_at);
            }

            return $deviceSessionModel->isSessionActive($sessionId);
        } catch (Throwable $e) {
            log_message('error', 'DeviceSessionRecorder::isCurrentSessionActive failed: {message}', [
                'message' => $e->getMessage(),
            ]);

            return true;
        }
    }

    /**
     * Moves the device session row of $previousSessionId to the current PHP
     * session id (after a session id regeneration that keeps the same
     * signed-in person, e.g. administrator impersonation).
     */
    public function rekeySession(string $previousSessionId): void
    {
        $sessionId = session_id();

        if ($previousSessionId === '' || $sessionId === '' || $sessionId === false || $sessionId === $previousSessionId) {
            return;
        }

        try {
            /** @var DeviceSessionModel $deviceSessionModel */
            $deviceSessionModel = model(DeviceSessionModel::class);
            $deviceSessionModel->builder()
                ->where('session_id', $previousSessionId)
                ->update(['session_id' => $sessionId]);
        } catch (Throwable $e) {
            log_message('error', 'DeviceSessionRecorder::rekeySession failed: {message}', [
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * Terminates the current device session.
     */
    public function terminateCurrentSession(): void
    {
        $sessionId = $this->currentSessionId();

        if ($sessionId === '') {
            return;
        }

        try {
            /** @var DeviceSessionModel $deviceSessionModel */
            $deviceSessionModel = model(DeviceSessionModel::class);
            $deviceSessionModel->terminateSession($sessionId);

            $uuid = session(self::SESSION_KEY);
            if (is_string($uuid) && $uuid !== '') {
                $deviceSessionModel->where('uuid', $uuid)->where('logged_out_at')
                    ->set('logged_out_at', Time::now()->format('Y-m-d H:i:s'))->update();
            }
        } catch (Throwable $e) {
            log_message('error', 'DeviceSessionRecorder::terminateCurrentSession failed: {message}', [
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * The live PHP session id ('' when no session is active).
     */
    protected function currentSessionId(): string
    {
        $id = session_id();

        return is_string($id) ? $id : '';
    }
}
