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

namespace Daycry\Auth\Authentication;

use Daycry\Auth\Config\AuthSecurity;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\AuthenticationException;
use Daycry\Auth\Interfaces\MfaPolicyInterface;
use Daycry\Auth\Interfaces\PasswordValidatorInterface;
use Daycry\Auth\Result;

/**
 * Class Passwords
 *
 * Provides a central location to handle password
 * related tasks like hashing, verifying, validating, etc.
 */
class Passwords
{
    public function __construct(protected AuthSecurity $config)
    {
    }

    /**
     * Hash a password.
     *
     * @return false|string|null
     */
    public function hash(string $password)
    {
        return password_hash($password, $this->config->hashAlgorithm, $this->getHashOptions());
    }

    private function getHashOptions(): array
    {
        if (
            (defined('PASSWORD_ARGON2I') && $this->config->hashAlgorithm === PASSWORD_ARGON2I)
            || (defined('PASSWORD_ARGON2ID') && $this->config->hashAlgorithm === PASSWORD_ARGON2ID)
        ) {
            return [
                'memory_cost' => $this->config->hashMemoryCost,
                'time_cost'   => $this->config->hashTimeCost,
                'threads'     => $this->config->hashThreads,
            ];
        }

        return [
            'cost' => $this->config->hashCost,
        ];
    }

    /**
     * Hash a password.
     *
     * @return false|string|null
     *
     * @deprecated This is only for backward compatibility.
     */
    public function hashDanger(string $password)
    {
        return password_hash(
            base64_encode(
                hash('sha384', $password, true),
            ),
            $this->config->hashAlgorithm,
            $this->getHashOptions(),
        );
    }

    /**
     * Verifies a password against a previously hashed password.
     *
     * @param string $password The password we're checking
     * @param string $hash     The previously hashed password
     */
    public function verify(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    /**
     * Checks to see if a password should be rehashed.
     */
    public function needsRehash(string $hashedPassword): bool
    {
        return password_needs_rehash($hashedPassword, $this->config->hashAlgorithm, $this->getHashOptions());
    }

    /**
     * Checks a password against all of the Validators specified
     * in `$passwordValidators` setting in Config\Auth.php.
     *
     * @throws AuthenticationException
     */
    public function check(string $password, ?User $user = null): Result
    {
        if (null === $user) {
            throw AuthenticationException::forNoEntityProvided();
        }

        $password = trim($password);

        if ($password === '') {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.errorPasswordEmpty'),
            ]);
        }

        // NIST SP 800-63B-4: a password that is the only authenticator needs
        // the longer, opt-in minimum (checked first so the message explains
        // why a password that satisfies the base minimum is still too short).
        $singleFactorMinimum = $this->singleFactorMinimumFor($user);

        if ($singleFactorMinimum > 0 && mb_strlen($password, 'UTF-8') < $singleFactorMinimum) {
            return new Result([
                'success'   => false,
                'reason'    => lang('AuthFactors.errorPasswordLengthSingleFactor', [$singleFactorMinimum]),
                'extraInfo' => lang('Auth.suggestPasswordLength'),
            ]);
        }

        foreach ($this->config->passwordValidators as $className) {
            /** @var PasswordValidatorInterface $class */
            $class = new $className($this->config);

            $result = $class->check($password, $user);
            if (! $result->isOK()) {
                return $result;
            }
        }

        return new Result([
            'success' => true,
        ]);
    }

    /**
     * The minimum password length that applies to $user (null = an account
     * that does not exist yet): the single-factor minimum when that profile
     * is enabled and applies, otherwise `$minimumPasswordLength`.
     */
    public function minimumLengthFor(?User $user): int
    {
        return max($this->config->minimumPasswordLength, $this->singleFactorMinimumFor($user));
    }

    /**
     * Returns `AuthSecurity::$minimumPasswordLengthSingleFactor` when the
     * profile is enabled, longer than the base minimum and $user is protected
     * by the password alone; 0 otherwise.
     */
    protected function singleFactorMinimumFor(?User $user): int
    {
        $minimum = (int) (setting('AuthSecurity.minimumPasswordLengthSingleFactor') ?? 0);

        if ($minimum <= $this->config->minimumPasswordLength) {
            return 0;
        }

        return $this->isSingleFactorAccount($user) ? $minimum : 0;
    }

    /**
     * Whether the password is (or will be) the account's only authenticator:
     * no confirmed second factor is enrolled and mandatory MFA does not apply.
     * An account that has not been saved yet (a registration) has no factor.
     *
     * Factor detection delegates to `service('mfaPolicy')`, so a replaced
     * policy also decides what counts as a second factor here.
     */
    protected function isSingleFactorAccount(?User $user): bool
    {
        if (! $user instanceof User || $user->id === null) {
            return true;
        }

        /** @var MfaPolicyInterface $policy */
        $policy = service('mfaPolicy');

        return ! $policy->hasFactor($user) && ! $policy->requires($user);
    }

    /**
     * Returns the validation rule for max length.
     */
    public static function getMaxLengthRule(): string
    {
        if (config('AuthSecurity')->hashAlgorithm === PASSWORD_BCRYPT) {
            return 'max_byte[72]';
        }

        return 'max_length[255]';
    }
}
