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

namespace Daycry\Auth\Services;

use CodeIgniter\Events\Events;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserIdentity;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Interfaces\SmsSenderInterface;
use Daycry\Auth\Interfaces\SmsTwoFactorInterface;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Result;
use JsonException;
use Throwable;

/**
 * SMS two-factor authentication (NIST SP 800-63B "restricted" authenticator).
 *
 * Storage (identities table):
 * - `phone` rows: `name` = `verified` | `pending`, `secret` = the E.164
 *   number encrypted with `service('encrypter')`, `secret2` = code state of a
 *   pending enrolment, `expires` = code expiry.
 * - `sms_2fa` row: the Sms2FA login marker (`name` = `login`, random
 *   `secret`, `extra` = pending message) with its code state in `secret2`.
 *
 * Code state (JSON): `h` = sha256(salt|code) (absent until a code is sent),
 * `s` = salt, `a` = failed attempts, `t` = last send time, `n`/`w` = sends in
 * the hourly window starting at `w`. Codes are single use, expire after
 * `$smsCodeLifetime`, die after `$smsCodeMaxAttempts` wrong guesses and sends
 * are limited by `$smsResendThrottle` and `$smsMaxSendsPerHour`.
 *
 * Events: `sms-phone-verified` ($user), `sms-phone-removed` ($user).
 */
class SmsTwoFactor implements SmsTwoFactorInterface
{
    public const PHONE_VERIFIED = 'verified';
    public const PHONE_PENDING  = 'pending';
    public const LOGIN_NAME     = 'login';

    /**
     * {@inheritDoc}
     */
    public function isEnabled(): bool
    {
        return (bool) (setting('AuthSecurity.smsTwoFactorEnabled') ?? false);
    }

    /**
     * {@inheritDoc}
     */
    public function normalizePhone(string $input): ?string
    {
        if (strlen($input) > 32) {
            return null;
        }

        $phone = str_replace([' ', '-', '.', '(', ')', "\u{00A0}"], '', trim($input));

        if (str_starts_with($phone, '00')) {
            $phone = '+' . substr($phone, 2);
        }

        return preg_match('/\A\+[1-9][0-9]{6,14}\z/', $phone) === 1 ? $phone : null;
    }

    /**
     * {@inheritDoc}
     */
    public function mask(string $phoneNumber): string
    {
        $digits = ltrim($phoneNumber, '+');
        $length = strlen($digits);

        if ($length < 5) {
            return str_repeat('*', $length);
        }

        return '+' . substr($digits, 0, 2) . str_repeat('*', $length - 4) . substr($digits, -2);
    }

    /**
     * {@inheritDoc}
     */
    public function verifiedPhone(User $user): ?string
    {
        return $this->decryptPhone($this->phoneIdentity($user, self::PHONE_VERIFIED));
    }

    /**
     * {@inheritDoc}
     */
    public function pendingPhone(User $user): ?string
    {
        return $this->decryptPhone($this->phoneIdentity($user, self::PHONE_PENDING));
    }

    /**
     * {@inheritDoc}
     */
    public function hasVerifiedPhone(User $user): bool
    {
        return $user->id !== null && $this->phoneIdentity($user, self::PHONE_VERIFIED) instanceof UserIdentity;
    }

    /**
     * {@inheritDoc}
     */
    public function startEnrollment(User $user, string $phoneNumber): Result
    {
        $phone = $this->normalizePhone($phoneNumber);

        if ($phone === null) {
            return $this->failure('AuthFactors.smsInvalidPhone');
        }

        $previous = $this->phoneIdentity($user, self::PHONE_PENDING);
        $state    = $previous instanceof UserIdentity ? $this->state($previous) : [];

        if (($denied = $this->sendDenied($state)) instanceof Result) {
            return $denied;
        }

        $model = $this->identityModel();
        $model->where('user_id', $user->id)
            ->where('type', IdentityType::PHONE->value)
            ->where('name', self::PHONE_PENDING)
            ->delete();

        $model->insert([
            'user_id' => $user->id,
            'type'    => IdentityType::PHONE->value,
            'name'    => self::PHONE_PENDING,
            'secret'  => base64_encode((string) service('encrypter')->encrypt($phone)),
            'secret2' => $this->encodeState($this->carryLimits($state)),
        ]);

        $identity = $this->phoneIdentity($user, self::PHONE_PENDING);

        return $identity instanceof UserIdentity
            ? $this->sendCode($identity, $phone)
            : $this->failure('AuthFactors.smsSendFailed');
    }

    /**
     * {@inheritDoc}
     */
    public function resendEnrollmentCode(User $user): Result
    {
        $identity = $this->phoneIdentity($user, self::PHONE_PENDING);
        $phone    = $this->decryptPhone($identity);

        if (! $identity instanceof UserIdentity || $phone === null) {
            return $this->failure('AuthFactors.smsNoPendingPhone');
        }

        if (($denied = $this->sendDenied($this->state($identity))) instanceof Result) {
            return $denied;
        }

        return $this->sendCode($identity, $phone);
    }

    /**
     * {@inheritDoc}
     */
    public function confirmEnrollment(User $user, string $code): Result
    {
        $identity = $this->phoneIdentity($user, self::PHONE_PENDING);

        if (! $identity instanceof UserIdentity) {
            return $this->failure('AuthFactors.smsNoPendingPhone');
        }

        if (! $this->checkCode($identity, $code)) {
            return $this->failure('AuthFactors.smsInvalidCode');
        }

        $model = $this->identityModel();
        $model->where('user_id', $user->id)
            ->where('type', IdentityType::PHONE->value)
            ->where('name', self::PHONE_VERIFIED)
            ->delete();
        $model->builder()->where('id', $identity->id)->update([
            'name'       => self::PHONE_VERIFIED,
            'secret2'    => null,
            'expires'    => null,
            'updated_at' => Time::now()->format('Y-m-d H:i:s'),
        ]);

        $phone = (string) $this->decryptPhone($identity);

        service('auditLogger')->record(AuditLogger::EVENT_PHONE_VERIFIED, (int) $user->id, ['phone' => $this->mask($phone)]);
        Events::trigger('sms-phone-verified', $user);

        return new Result(['success' => true]);
    }

    /**
     * {@inheritDoc}
     */
    public function removePhone(User $user): void
    {
        $had = $this->hasVerifiedPhone($user);

        $model = $this->identityModel();
        $model->where('user_id', $user->id)->where('type', IdentityType::PHONE->value)->delete();
        $model->where('user_id', $user->id)->where('type', IdentityType::SMS_2FA->value)->delete();

        if ($had) {
            service('auditLogger')->record(AuditLogger::EVENT_PHONE_REMOVED, (int) $user->id);
            Events::trigger('sms-phone-removed', $user);
        }
    }

    /**
     * {@inheritDoc}
     */
    public function createLoginChallenge(User $user, string $message): void
    {
        $previous = $this->loginIdentity($user);
        $state    = $previous instanceof UserIdentity ? $this->state($previous) : [];

        $model = $this->identityModel();
        $model->deleteIdentitiesByType($user, IdentityType::SMS_2FA->value);
        $model->insert([
            'user_id' => $user->id,
            'type'    => IdentityType::SMS_2FA->value,
            'name'    => self::LOGIN_NAME,
            'secret'  => 'sms_' . bin2hex(random_bytes(16)),
            'secret2' => $this->encodeState($this->carryLimits($state)),
            'extra'   => $message,
        ]);
    }

    /**
     * {@inheritDoc}
     */
    public function sendLoginCode(User $user): Result
    {
        $identity = $this->loginIdentity($user);
        $phone    = $this->verifiedPhone($user);

        if (! $identity instanceof UserIdentity || $phone === null) {
            return $this->failure('AuthFactors.smsNotEnrolled');
        }

        if (($denied = $this->sendDenied($this->state($identity))) instanceof Result) {
            return $denied;
        }

        return $this->sendCode($identity, $phone);
    }

    /**
     * {@inheritDoc}
     */
    public function verifyLoginCode(User $user, string $code): bool
    {
        $identity = $this->loginIdentity($user);

        return $identity instanceof UserIdentity && $this->checkCode($identity, $code);
    }

    /**
     * Generates a code, stores its salted hash on $identity and texts it.
     */
    protected function sendCode(UserIdentity $identity, string $phone): Result
    {
        $code     = str_pad((string) random_int(0, 999_999), 6, '0', STR_PAD_LEFT);
        $salt     = bin2hex(random_bytes(16));
        $now      = time();
        $state    = $this->state($identity);
        $window   = (int) ($state['w'] ?? 0);
        $inWindow = $window > 0 && $now - $window < HOUR;
        $lifetime = max(30, (int) (setting('AuthSecurity.smsCodeLifetime') ?? 300));

        $newState = [
            'h' => hash('sha256', $salt . '|' . $code),
            's' => $salt,
            'a' => 0,
            't' => $now,
            'n' => $inWindow ? (int) ($state['n'] ?? 0) + 1 : 1,
            'w' => $inWindow ? $window : $now,
        ];

        $this->identityModel()->builder()->where('id', $identity->id)->update([
            'secret2' => $this->encodeState($newState),
            'expires' => Time::createFromTimestamp($now + $lifetime)->format('Y-m-d H:i:s'),
        ]);

        $message = lang('AuthFactors.smsCodeMessage', [$code, (int) ceil($lifetime / MINUTE)]);

        try {
            /** @var SmsSenderInterface $sender */
            $sender = service('smsSender');
            $sent   = $sender->send($phone, $message);
        } catch (Throwable $e) {
            log_message('error', 'SMS delivery failed: {message}', ['message' => $e->getMessage()]);
            $sent = false;
        }

        if (! $sent) {
            // The code never reached the user: void it (the send still counts
            // towards the hourly limit).
            unset($newState['h'], $newState['s']);
            $this->identityModel()->builder()->where('id', $identity->id)->update(['secret2' => $this->encodeState($newState)]);

            return $this->failure('AuthFactors.smsSendFailed');
        }

        return new Result(['success' => true]);
    }

    /**
     * Constant-time check of $code against the stored state of $identity;
     * counts failures and burns the code after the maximum attempts.
     */
    protected function checkCode(UserIdentity $identity, string $code): bool
    {
        $state = $this->state($identity);

        if (! isset($state['h'], $state['s']) || preg_match('/\A[0-9]{6}\z/', $code) !== 1) {
            $this->recordFailure($identity, $state);

            return false;
        }

        $expires = $identity->expires;
        if (! $expires instanceof Time || $expires->isBefore(Time::now())) {
            return false;
        }

        if (hash_equals((string) $state['h'], hash('sha256', $state['s'] . '|' . $code))) {
            unset($state['h'], $state['s']);
            $state['a'] = 0;
            $this->identityModel()->builder()->where('id', $identity->id)->update(['secret2' => $this->encodeState($state)]);

            return true;
        }

        $this->recordFailure($identity, $state);

        return false;
    }

    /**
     * Counts a wrong guess; the code is voided once the maximum is reached.
     *
     * @param array<string, int|string> $state
     */
    protected function recordFailure(UserIdentity $identity, array $state): void
    {
        $state['a'] = (int) ($state['a'] ?? 0) + 1;

        if ($state['a'] >= max(1, (int) (setting('AuthSecurity.smsCodeMaxAttempts') ?? 5))) {
            unset($state['h'], $state['s']);
        }

        $this->identityModel()->builder()->where('id', $identity->id)->update(['secret2' => $this->encodeState($state)]);
    }

    /**
     * A failed Result when another code may not be sent yet.
     *
     * @param array<string, int|string> $state
     */
    protected function sendDenied(array $state): ?Result
    {
        $now      = time();
        $throttle = max(0, (int) (setting('AuthSecurity.smsResendThrottle') ?? 60));
        $last     = (int) ($state['t'] ?? 0);

        if ($throttle > 0 && $last > 0 && $now - $last < $throttle) {
            return new Result([
                'success' => false,
                'reason'  => lang('AuthFactors.smsResendTooSoon', [$throttle - ($now - $last)]),
            ]);
        }

        $max    = max(1, (int) (setting('AuthSecurity.smsMaxSendsPerHour') ?? 5));
        $window = (int) ($state['w'] ?? 0);

        if ($window > 0 && $now - $window < HOUR && (int) ($state['n'] ?? 0) >= $max) {
            return $this->failure('AuthFactors.smsTooManyCodes');
        }

        return null;
    }

    /**
     * Keeps only the rate-limit fields when a challenge row is replaced.
     *
     * @param array<string, int|string> $state
     *
     * @return array<string, int|string>
     */
    protected function carryLimits(array $state): array
    {
        return array_intersect_key($state, ['t' => true, 'n' => true, 'w' => true]);
    }

    /**
     * @return array<string, int|string>
     */
    protected function state(UserIdentity $identity): array
    {
        try {
            $state = json_decode((string) $identity->secret2, true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return [];
        }

        return is_array($state) ? $state : [];
    }

    /**
     * @param array<string, int|string> $state
     */
    protected function encodeState(array $state): string
    {
        return json_encode($state, JSON_THROW_ON_ERROR);
    }

    protected function phoneIdentity(User $user, string $name): ?UserIdentity
    {
        if ($user->id === null) {
            return null;
        }

        $identity = $this->identityModel()
            ->where('user_id', $user->id)
            ->where('type', IdentityType::PHONE->value)
            ->where('name', $name)
            ->first();

        return $identity instanceof UserIdentity ? $identity : null;
    }

    protected function loginIdentity(User $user): ?UserIdentity
    {
        if ($user->id === null) {
            return null;
        }

        $identity = $this->identityModel()
            ->where('user_id', $user->id)
            ->where('type', IdentityType::SMS_2FA->value)
            ->where('name', self::LOGIN_NAME)
            ->first();

        return $identity instanceof UserIdentity ? $identity : null;
    }

    protected function decryptPhone(?UserIdentity $identity): ?string
    {
        if (! $identity instanceof UserIdentity) {
            return null;
        }

        try {
            $raw   = base64_decode((string) $identity->secret, true);
            $phone = $raw === false ? '' : (string) service('encrypter')->decrypt($raw);
        } catch (Throwable) {
            return null;
        }

        return $phone === '' ? null : $phone;
    }

    protected function failure(string $langKey): Result
    {
        return new Result(['success' => false, 'reason' => lang($langKey)]);
    }

    protected function identityModel(): UserIdentityModel
    {
        /** @var UserIdentityModel */
        return model(UserIdentityModel::class);
    }
}
