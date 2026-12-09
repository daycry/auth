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

namespace Tests\Authentication\Passwords;

use CodeIgniter\Config\Services;
use Daycry\Auth\Authentication\Passwords;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\MfaPolicyInterface;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;

/**
 * NIST SP 800-63B-4 single-factor password length profile.
 *
 * @internal
 */
final class SingleFactorPasswordLengthTest extends DatabaseTestCase
{
    private const SHORT = 'Xq7#vR2!mKz9';      // 12 characters
    private const LONG  = 'Xq7#vR2!mKz9$Lw4'; // 16 characters

    private function passwords(): Passwords
    {
        return service('passwords');
    }

    private function savedUser(): User
    {
        $user = fake(UserModel::class, ['username' => 'sf' . bin2hex(random_bytes(3))]);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => $user->username . '@example.com', 'password' => self::LONG]);

        return model(UserModel::class)->findById($user->id);
    }

    public function testDisabledByDefault(): void
    {
        $this->assertSame(0, config('AuthSecurity')->minimumPasswordLengthSingleFactor);
        $this->assertTrue($this->passwords()->check(self::SHORT, new User(['username' => 'newbie', 'email' => 'newbie@example.com']))->isOK());
        $this->assertSame(8, $this->passwords()->minimumLengthFor(new User(['username' => 'newbie', 'email' => 'newbie@example.com'])));
    }

    public function testNewRegistrationNeedsTheLongerMinimum(): void
    {
        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 15]);
        $newUser = new User(['username' => 'newbie', 'email' => 'newbie@example.com']);

        $result = $this->passwords()->check(self::SHORT, $newUser);

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('AuthFactors.errorPasswordLengthSingleFactor', [15]), $result->reason());
        $this->assertTrue($this->passwords()->check(self::LONG, $newUser)->isOK());
        $this->assertSame(15, $this->passwords()->minimumLengthFor($newUser));
        $this->assertSame(15, $this->passwords()->minimumLengthFor(null));
    }

    public function testSavedAccountWithoutSecondFactorNeedsTheLongerMinimum(): void
    {
        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 15]);

        $this->assertFalse($this->passwords()->check(self::SHORT, $this->savedUser())->isOK());
    }

    public function testPendingTotpIsNotASecondFactor(): void
    {
        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 15]);
        $user = $this->savedUser();
        $user->enableTotp('Test');

        $this->assertFalse($this->passwords()->check(self::SHORT, $user)->isOK());
    }

    public function testConfirmedTotpKeepsTheBaseMinimum(): void
    {
        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 15]);
        $user = $this->savedUser();
        $user->enableTotp('Test');
        $user->confirmTotp();

        $this->assertTrue($this->passwords()->check(self::SHORT, $user)->isOK());
        $this->assertSame(8, $this->passwords()->minimumLengthFor($user));
    }

    public function testMandatoryMfaKeepsTheBaseMinimum(): void
    {
        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 15, 'mfaRequired' => true]);

        $this->assertTrue($this->passwords()->check(self::SHORT, $this->savedUser())->isOK());
    }

    public function testEnrolledFactorsComeFromTheMfaPolicyService(): void
    {
        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 15]);
        $policy = $this->createMock(MfaPolicyInterface::class);
        $policy->method('requires')->willReturn(false);
        $policy->method('hasFactor')->willReturn(true);
        Services::injectMock('mfaPolicy', $policy);

        $this->assertTrue($this->passwords()->check(self::SHORT, $this->savedUser())->isOK());
    }

    public function testAProfileShorterThanTheBaseMinimumChangesNothing(): void
    {
        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 6, 'minimumPasswordLength' => 10]);
        $newUser = new User(['username' => 'newbie', 'email' => 'newbie@example.com']);

        $this->assertSame(10, $this->passwords()->minimumLengthFor($newUser));
        $this->assertSame(lang('Auth.errorPasswordLength', [10]), $this->passwords()->check('Xq7#vR2!m', $newUser)->reason());
    }
}
