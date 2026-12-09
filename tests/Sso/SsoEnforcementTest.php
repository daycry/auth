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

namespace Tests\Sso;

use Config\Services;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Result;
use Tests\Support\CapturingEmail;
use Tests\Support\Sso\FakeOidcProvider;
use Tests\Support\Sso\SsoTestCase;

/**
 * `enforce`: members of the connection's domains must use SSO.
 *
 * @internal
 */
final class SsoEnforcementTest extends SsoTestCase
{
    private const PASSWORD = 'Correct-Horse-Battery-9';

    private SsoConnection $connection;

    protected function setUp(): void
    {
        parent::setUp();
        $this->connection = $this->connection('oidc', FakeOidcProvider::connectionConfig(), ['enforce' => true]);
        $this->userWithEmail('jane@acme.test', self::PASSWORD);
        $this->userWithEmail('bob@other.test', self::PASSWORD);
    }

    private function attempt(array $credentials): Result
    {
        Services::resetSingle('auth');

        return auth('session')->attempt($credentials);
    }

    public function testPasswordSignInIsRefusedForEnforcedDomains(): void
    {
        $result = $this->attempt(['email' => 'jane@acme.test', 'password' => self::PASSWORD]);

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('AuthOrganizations.ssoRequired'), $result->reason());
        $this->assertFalse(auth('session')->loggedIn());

        // The answer depends on the domain only: a wrong password or an
        // unknown account of the domain gets the same message.
        $this->assertSame(lang('AuthOrganizations.ssoRequired'), $this->attempt(['email' => 'jane@acme.test', 'password' => 'wrong'])->reason());
        $this->assertSame(lang('AuthOrganizations.ssoRequired'), $this->attempt(['email' => 'ghost@ACME.test', 'password' => 'whatever'])->reason());
    }

    public function testUsernameSignInIsRefusedOnlyAfterThePasswordMatched(): void
    {
        $this->assertSame(lang('Auth.invalidPassword'), $this->attempt(['username' => 'jane_acme_test', 'password' => 'wrong'])->reason());
        $this->assertSame(lang('AuthOrganizations.ssoRequired'), $this->attempt(['username' => 'jane_acme_test', 'password' => self::PASSWORD])->reason());
    }

    public function testOtherDomainsAndNonEnforcingConnectionsKeepPasswordSignIn(): void
    {
        $this->assertTrue($this->attempt(['email' => 'bob@other.test', 'password' => self::PASSWORD])->isOK());

        auth('session')->logout();
        service('ssoConnectionRepository')->update($this->connection, ['enforce' => false]);
        $this->assertTrue($this->attempt(['email' => 'jane@acme.test', 'password' => self::PASSWORD])->isOK());
    }

    public function testDisabledConnectionsOrFeatureDoNotEnforce(): void
    {
        service('ssoConnectionRepository')->update($this->connection, ['enabled' => false]);
        $this->assertTrue($this->attempt(['email' => 'jane@acme.test', 'password' => self::PASSWORD])->isOK());

        auth('session')->logout();
        service('ssoConnectionRepository')->update($this->connection, ['enabled' => true]);
        setting('AuthOrganizations.ssoEnabled', false);
        $this->assertTrue($this->attempt(['email' => 'jane@acme.test', 'password' => self::PASSWORD])->isOK());
    }

    public function testLoginFormShowsTheSsoMessage(): void
    {
        $result = $this->post('login', ['email' => 'jane@acme.test', 'password' => self::PASSWORD]);

        $result->assertRedirect();
        $this->assertSame(lang('AuthOrganizations.ssoRequired'), session('error'));
    }

    public function testMagicLinksAreNotSentToEnforcedAccounts(): void
    {
        $this->post('login/magic-link', ['email' => 'jane@acme.test'])->assertRedirect();
        $this->post('login/magic-link', ['email' => 'bob@other.test'])->assertRedirect();

        $this->assertSame([], CapturingEmail::sentTo('jane@acme.test'));
        $this->assertCount(1, CapturingEmail::sentTo('bob@other.test'));
    }
}
