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

namespace Tests\Controllers;

use Daycry\Auth\Commands\UserCommand;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\SelfServiceTestCase;

/**
 * Every password-creation path honours the NIST SP 800-63B-4 single-factor
 * minimum (`AuthSecurity::$minimumPasswordLengthSingleFactor`).
 *
 * @internal
 */
final class SingleFactorPasswordProfileTest extends SelfServiceTestCase
{
    private const SHORT = 'Qz8#wN3!pLx7';      // 12 characters
    private const LONG  = 'Qz8#wN3!pLx7$Rv5'; // 16 characters

    protected function setUp(): void
    {
        parent::setUp();

        $this->injectMockAttributesSecurity(['minimumPasswordLengthSingleFactor' => 15]);
    }

    protected function tearDown(): void
    {
        UserCommand::resetInputOutput();
        setting()->forget('Auth.allowRegistration');

        parent::tearDown();
    }

    private function message(): string
    {
        return lang('AuthFactors.errorPasswordLengthSingleFactor', [15]);
    }

    private function withConfirmedTotp(User $user): User
    {
        $user->enableTotp('Test');
        $user->confirmTotp();

        return $user;
    }

    public function testRegistrationRequiresTheSingleFactorMinimum(): void
    {
        setting('Auth.allowRegistration', true);

        $result = $this->withBodyFormat('json')->post('register', [
            'email'            => 'short@example.com',
            'username'         => 'shortpass',
            'password'         => self::SHORT,
            'password_confirm' => self::SHORT,
        ]);

        $result->assertStatus(422);
        $this->assertSame($this->message(), json_decode($result->getJSON(), true)['errors']['password'] ?? null);
        $this->dontSeeInDatabase($this->tables['identities'], ['secret' => 'short@example.com']);
    }

    public function testRegistrationAcceptsALongPassword(): void
    {
        setting('Auth.allowRegistration', true);

        $result = $this->withBodyFormat('json')->post('register', [
            'email'            => 'long@example.com',
            'username'         => 'longpass',
            'password'         => self::LONG,
            'password_confirm' => self::LONG,
        ]);

        $result->assertStatus(201);
    }

    public function testSelfServiceChangeWithoutASecondFactorNeedsTheLongerMinimum(): void
    {
        $user = $this->userWithPassword();

        $this->signedInAs($user)->post('account/security/password', [
            'current_password'     => self::PASSWORD,
            'new_password'         => self::SHORT,
            'new_password_confirm' => self::SHORT,
        ])->assertRedirect();

        $this->assertSame($this->message(), $this->flash('error'));
    }

    public function testSelfServiceChangeWithAConfirmedSecondFactorKeepsTheBaseMinimum(): void
    {
        $user = $this->withConfirmedTotp($this->userWithPassword());

        $this->signedInAs($user)->post('account/security/password', [
            'current_password'     => self::PASSWORD,
            'new_password'         => self::SHORT,
            'new_password_confirm' => self::SHORT,
        ])->assertRedirect();

        $this->assertSame(lang('Auth.changePasswordSuccess'), $this->flash('message'), $this->errorHint());
    }

    public function testForcedResetNeedsTheLongerMinimum(): void
    {
        $user = $this->userWithPassword();
        $user->forcePasswordReset();

        $result = $this->signedInAs($user)->post('auth/force-reset', [
            'current_password'     => self::PASSWORD,
            'new_password'         => self::SHORT,
            'new_password_confirm' => self::SHORT,
        ]);

        $result->assertSessionHas('error', $this->message());
    }

    public function testCliCreateNeedsTheLongerMinimum(): void
    {
        $io = new MockInputOutput();
        $io->setInputs([self::SHORT, self::SHORT]);
        UserCommand::setInputOutput($io);

        command('auth:user create -n cliuser -e cliuser@example.com');

        $this->assertStringContainsString($this->message(), $io->getOutputs());
        $this->assertNull(model(UserModel::class)->findByCredentials(['email' => 'cliuser@example.com']));
    }

    public function testCliCreateAcceptsALongPassword(): void
    {
        $io = new MockInputOutput();
        $io->setInputs([self::LONG, self::LONG]);
        UserCommand::setInputOutput($io);

        command('auth:user create -n cliuser -e cliuser@example.com');

        $this->assertInstanceOf(User::class, model(UserModel::class)->findByCredentials(['email' => 'cliuser@example.com']));
    }

    public function testCliPasswordChangeUsesTheAccountsFactors(): void
    {
        $this->userWithPassword('single@example.com');
        $this->withConfirmedTotp($this->userWithPassword('multi@example.com'));

        $io = new MockInputOutput();
        $io->setInputs(['y', self::SHORT, self::SHORT]);
        UserCommand::setInputOutput($io);
        command('auth:user password -e single@example.com');
        $this->assertStringContainsString($this->message(), $io->getOutputs());

        $io = new MockInputOutput();
        $io->setInputs(['y', self::SHORT, self::SHORT]);
        UserCommand::setInputOutput($io);
        command('auth:user password -e multi@example.com');
        $this->assertStringContainsString('Password for "multi" set', $io->getOutputs());
    }
}
