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

use CodeIgniter\Config\Factories;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Commands\LdapCommand;
use Daycry\Auth\Commands\UserCommand;
use Daycry\Auth\Config\AuthLdap;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\CapturingEmail;
use Tests\Support\FakeLdapConnection;
use Tests\Support\SelfServiceTestCase;

/**
 * Directory-managed (LDAP) accounts cannot change or reset their password
 * locally; `auth:ldap test` diagnostics.
 *
 * @internal
 */
final class LdapManagedPasswordTest extends SelfServiceTestCase
{
    private AuthLdap $ldap;

    protected function setUp(): void
    {
        parent::setUp();

        $this->ldap               = new AuthLdap();
        $this->ldap->enabled      = true;
        $this->ldap->hosts        = ['dc1.example.com'];
        $this->ldap->baseDn       = 'DC=example,DC=com';
        $this->ldap->bindDn       = 'CN=svc,DC=example,DC=com';
        $this->ldap->bindPassword = 'service-secret';
        $this->ldap->groupMap     = ['CN=Admins,DC=example,DC=com' => 'admin'];
        Factories::injectMock('config', 'AuthLdap', $this->ldap);
    }

    protected function tearDown(): void
    {
        UserCommand::resetInputOutput();
        LdapCommand::resetInputOutput();

        parent::tearDown();
    }

    private function linked(User $user): User
    {
        model(UserIdentityModel::class)->insert([
            'user_id' => $user->id,
            'type'    => IdentityType::LDAP->value,
            'secret'  => 'dn:cn=member,dc=example,dc=com',
            'name'    => 'CN=member,DC=example,DC=com',
        ]);

        return $user;
    }

    public function testSelfServicePasswordChangeIsRefused(): void
    {
        $user = $this->linked($this->userWithPassword());

        $this->signedInAs($user)->post('account/security/password', [
            'current_password'     => self::PASSWORD,
            'new_password'         => 'Another-Long-Pass-77',
            'new_password_confirm' => 'Another-Long-Pass-77',
        ]);

        $this->assertSame(lang('AuthFactors.ldapPasswordManaged'), $this->flash('error'));
    }

    public function testUnlinkedAccountsAreUnaffected(): void
    {
        $this->signedInAs($this->userWithPassword())->post('account/security/password', [
            'current_password'     => self::PASSWORD,
            'new_password'         => 'Another-Long-Pass-77',
            'new_password_confirm' => 'Another-Long-Pass-77',
        ]);

        $this->assertSame(lang('Auth.changePasswordSuccess'), $this->flash('message'), $this->errorHint());
    }

    public function testDisabledLdapDoesNotLockTheAccountOut(): void
    {
        $this->ldap->enabled = false;
        $user                = $this->linked($this->userWithPassword());

        $this->signedInAs($user)->post('account/security/password', [
            'current_password'     => self::PASSWORD,
            'new_password'         => 'Another-Long-Pass-77',
            'new_password_confirm' => 'Another-Long-Pass-77',
        ]);

        $this->assertSame(lang('Auth.changePasswordSuccess'), $this->flash('message'), $this->errorHint());
    }

    public function testResetRequestSendsNothingButLooksTheSame(): void
    {
        $this->linked($this->userWithPassword());

        $result = $this->post('password-reset', ['email' => 'member@example.com']);

        $result->assertRedirectTo(url_to('password-reset-message'));
        $this->assertSame([], CapturingEmail::sentTo('member@example.com'));
        $this->dontSeeInDatabase($this->tables['identities'], ['type' => IdentityType::RESET_PASSWORD->value]);
    }

    public function testResetWithATokenIsRefused(): void
    {
        $user = $this->linked($this->userWithPassword());
        $raw  = 'reset-token-' . bin2hex(random_bytes(8));
        model(UserIdentityModel::class)->insert([
            'user_id' => $user->id,
            'type'    => IdentityType::RESET_PASSWORD->value,
            'secret'  => hash('sha256', $raw),
            'expires' => Time::now()->addSeconds(600)->format('Y-m-d H:i:s'),
        ]);

        $this->post('password-reset/verify', [
            'token'            => $raw,
            'password'         => 'Another-Long-Pass-77',
            'password_confirm' => 'Another-Long-Pass-77',
        ]);

        $this->assertSame(lang('AuthFactors.ldapPasswordManaged'), session('error'));
        $this->assertTrue(service('passwords')->verify(self::PASSWORD, model(UserIdentityModel::class)->getIdentityByType($user, IdentityType::EMAIL_PASSWORD->value)->secret2));
    }

    public function testForcedResetIsRefused(): void
    {
        $user = $this->linked($this->userWithPassword());
        $user->forcePasswordReset();

        $result = $this->signedInAs($user)->post('auth/force-reset', [
            'current_password'     => self::PASSWORD,
            'new_password'         => 'Another-Long-Pass-77',
            'new_password_confirm' => 'Another-Long-Pass-77',
        ]);

        $result->assertSessionHas('error', lang('AuthFactors.ldapPasswordManaged'));
    }

    public function testCliPasswordChangeIsRefused(): void
    {
        $this->linked($this->userWithPassword());

        $io = new MockInputOutput();
        $io->setInputs(['y', 'Another-Long-Pass-77', 'Another-Long-Pass-77']);
        UserCommand::setInputOutput($io);
        command('auth:user password -e member@example.com');

        $this->assertStringContainsString(lang('AuthFactors.ldapPasswordManaged'), $io->getOutputs());
    }

    public function testLdapTestCommandPrintsTheLookupWithoutSecrets(): void
    {
        $directory = FakeLdapConnection::install($this->ldap);
        $directory->addEntry('CN=Ada,DC=example,DC=com', 'Directory-Pass-1', [
            'mail'           => ['ada@example.com'],
            'sAMAccountName' => ['ada'],
            'memberOf'       => ['CN=Admins,DC=example,DC=com'],
        ]);

        $io = new MockInputOutput();
        LdapCommand::setInputOutput($io);
        command('auth:ldap test ada@example.com');
        $output = $io->getOutputs();

        $this->assertStringContainsString('Entries found: 1', $output);
        $this->assertStringContainsString('CN=Ada,DC=example,DC=com', $output);
        $this->assertStringContainsString('Mapped local groups: admin', $output);
        $this->assertStringNotContainsString('service-secret', $output);
        $this->assertSame(['CN=svc,DC=example,DC=com'], array_column($directory->binds, 0), 'Only the service account binds.');
    }

    public function testLdapTestCommandReportsNoMatch(): void
    {
        FakeLdapConnection::install($this->ldap);

        $io = new MockInputOutput();
        LdapCommand::setInputOutput($io);
        command('auth:ldap test ghost@example.com');

        $this->assertStringContainsString('Entries found: 0', $io->getOutputs());
    }
}
