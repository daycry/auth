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

namespace Tests\Authentication;

use CodeIgniter\Config\Factories;
use CodeIgniter\Config\Services;
use CodeIgniter\Test\Mock\MockEvents;
use Daycry\Auth\Config\AuthLdap;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Libraries\Ldap\ExtLdapConnection;
use Daycry\Auth\Models\GroupModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Result;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Support\ComposableUserProvider;
use Tests\Support\DatabaseTestCase;
use Tests\Support\FakeLdapConnection;
use Tests\Support\ProvisionedUser;

/**
 * LDAP / Active Directory as a credential source of the session authenticator.
 *
 * @internal
 */
final class LdapLoginTest extends DatabaseTestCase
{
    private const ADA_DN = 'CN=Ada Lovelace,OU=People,DC=example,DC=com';

    private AuthLdap $ldap;
    private FakeLdapConnection $directory;

    protected function setUp(): void
    {
        parent::setUp();

        Services::injectMock('events', new MockEvents());
        $_SESSION = [];

        $this->ldap                  = new AuthLdap();
        $this->ldap->enabled         = true;
        $this->ldap->hosts           = ['dc1.example.com'];
        $this->ldap->baseDn          = 'DC=example,DC=com';
        $this->ldap->bindDn          = 'CN=svc,DC=example,DC=com';
        $this->ldap->bindPassword    = 'service-secret';
        $this->ldap->jitProvisioning = true;
        $this->ldap->groupMap        = [
            'CN=Admins,OU=Groups,DC=example,DC=com'  => 'ldapadmins',
            'CN=Editors,OU=Groups,DC=example,DC=com' => 'ldapeditors',
        ];
        Factories::injectMock('config', 'AuthLdap', $this->ldap);

        fake(GroupModel::class, ['name' => 'ldapadmins']);
        fake(GroupModel::class, ['name' => 'ldapeditors']);

        $this->directory = FakeLdapConnection::install($this->ldap);
        $this->directory->addEntry(self::ADA_DN, 'Directory-Pass-1', [
            'mail'           => ['ada@example.com'],
            'sAMAccountName' => ['ada'],
            'displayName'    => ['Ada Lovelace'],
            'objectGUID'     => [hex2bin('0123456789abcdef0123456789abcdef')],
            'memberOf'       => ['CN=Admins,OU=Groups,DC=example,DC=com', 'CN=Unmapped,OU=Groups,DC=example,DC=com'],
        ]);
    }

    protected function tearDown(): void
    {
        $_SESSION = [];

        parent::tearDown();
    }

    private function attempt(string $email, string $password): Result
    {
        Services::resetSingle('auth');

        return auth('session')->attempt(['email' => $email, 'password' => $password]);
    }

    private function localUser(string $email, string $password = 'Local-Pass-123'): User
    {
        $user = fake(UserModel::class, ['username' => strstr($email, '@', true) . 'local']);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => $email, 'password' => $password]);

        return model(UserModel::class)->findById($user->id);
    }

    public function testDisabledByDefault(): void
    {
        $this->assertFalse((new AuthLdap())->enabled);
        $this->assertFalse((new AuthLdap())->jitProvisioning);
        $this->assertTrue((new AuthLdap())->fallbackToLocal);
        $this->assertSame('ldaps', (new AuthLdap())->encryption);
    }

    #[TestWith([false])]
    #[TestWith([true])]
    public function testSuccessfulDirectoryLoginProvisionsAndSignsIn(bool $customProvider): void
    {
        if ($customProvider) {
            $this->injectMockAttributes(['userProvider' => ComposableUserProvider::class]);
        }

        $result = $this->attempt('ada@example.com', 'Directory-Pass-1');

        $this->assertTrue($result->isOK(), (string) $result->reason());
        $this->assertTrue(auth('session')->loggedIn());

        $user = auth('session')->user();
        $this->assertSame('ada@example.com', $user->email);
        $this->assertSame('ada', $user->username);
        $this->seeInDatabase($this->tables['identities'], [
            'user_id' => $user->id,
            'type'    => IdentityType::LDAP->value,
            'secret'  => 'guid:0123456789abcdef0123456789abcdef',
        ]);
        $this->assertInstanceOf($customProvider ? ProvisionedUser::class : User::class, $user);
        $this->assertTrue($user->inGroup('ldapadmins'));
        $this->assertFalse($user->inGroup('ldapeditors'));

        // Service account first, then the user's own bind.
        $this->assertSame(['CN=svc,DC=example,DC=com', self::ADA_DN], array_column($this->directory->binds, 0));
        $this->assertFalse($this->directory->connected, 'The connection is closed afterwards.');
    }

    public function testSecondLoginReusesTheLinkedAccount(): void
    {
        $this->attempt('ada@example.com', 'Directory-Pass-1');
        $first = auth('session')->user()->id;
        auth('session')->logout();

        $this->assertTrue($this->attempt('ada@example.com', 'Directory-Pass-1')->isOK());
        $this->assertSame($first, auth('session')->user()->id);
        $this->assertSame(1, model(UserModel::class)->countAllResults());
    }

    public function testWrongPasswordFailsAndCountsTowardsTheLockout(): void
    {
        $this->attempt('ada@example.com', 'Directory-Pass-1');
        $id = auth('session')->user()->id;
        auth('session')->logout();

        $result = $this->attempt('ada@example.com', 'wrong');

        $this->assertFalse($result->isOK());
        $this->assertFalse(auth('session')->loggedIn());
        $this->seeInDatabase($this->tables['users'], ['id' => $id, 'failed_login_count' => 1]);
    }

    public function testLinkedUserCannotUseTheLocalPassword(): void
    {
        $this->attempt('ada@example.com', 'Directory-Pass-1');
        auth('session')->logout();

        // The provisioned e-mail identity has no usable password; an empty
        // password never reaches the directory either.
        $this->assertFalse($this->attempt('ada@example.com', '')->isOK());
        $this->assertNotContains('', array_column($this->directory->binds, 1));
    }

    public function testEmptyPasswordIsNeverBound(): void
    {
        $user = service('ldapAuthenticator')->authenticate(['email' => 'ada@example.com'], '', null);

        $this->assertNull($user);
        $this->assertSame([], $this->directory->binds);
    }

    public function testInjectionCharactersAreEscaped(): void
    {
        $result = $this->attempt('*)(objectClass=*', 'Directory-Pass-1');

        $this->assertFalse($result->isOK());
        $this->assertStringContainsString('\2a\29\28objectClass=\2a', $this->directory->filters[0]);
        $this->assertStringNotContainsString('*)(objectClass=*', $this->directory->filters[0]);
    }

    public function testAmbiguousSearchIsRefused(): void
    {
        $this->directory->addEntry('CN=Ada Clone,OU=People,DC=example,DC=com', 'Directory-Pass-1', [
            'mail' => ['ada@example.com'],
        ]);

        $this->assertFalse($this->attempt('ada@example.com', 'Directory-Pass-1')->isOK());
        $this->assertSame(['CN=svc,DC=example,DC=com'], array_column($this->directory->binds, 0));
    }

    public function testUnknownDirectoryUserFails(): void
    {
        $this->assertFalse($this->attempt('nobody@example.com', 'whatever')->isOK());
    }

    public function testWithoutJitAnUnknownLocalUserCannotSignIn(): void
    {
        $this->ldap->jitProvisioning = false;

        $this->assertFalse($this->attempt('ada@example.com', 'Directory-Pass-1')->isOK());
        $this->assertSame(0, model(UserModel::class)->countAllResults());
    }

    public function testBannedLinkedUserIsRefused(): void
    {
        $this->attempt('ada@example.com', 'Directory-Pass-1');
        $user = auth('session')->user();
        auth('session')->logout();
        $this->assertInstanceOf(User::class, $user);
        $user->ban('Suspended');

        $result = $this->attempt('ada@example.com', 'Directory-Pass-1');

        $this->assertFalse($result->isOK());
        $this->assertSame('Suspended', $result->reason());
        $this->assertFalse(auth('session')->loggedIn());
    }

    public function testGroupSyncAddsAndRemovesOnlyMappedGroups(): void
    {
        $this->attempt('ada@example.com', 'Directory-Pass-1');
        $user = auth('session')->user();
        fake(GroupModel::class, ['name' => 'localonly']);
        $this->assertInstanceOf(User::class, $user);
        $user->addGroup('localonly');
        auth('session')->logout();

        $this->directory->entries[self::ADA_DN]['memberof'] = ['CN=Editors,OU=Groups,DC=example,DC=com'];
        $this->attempt('ada@example.com', 'Directory-Pass-1');

        $fresh = model(UserModel::class)->findById($user->id);
        $this->assertInstanceOf(User::class, $fresh);
        $this->assertFalse($fresh->inGroup('ldapadmins'));
        $this->assertTrue($fresh->inGroup('ldapeditors'));
        $this->assertTrue($fresh->inGroup('localonly'), 'Unmapped local groups are untouched.');
    }

    public function testInsecureConfigurationIsRefused(): void
    {
        $this->ldap->encryption = 'none';

        $this->assertFalse($this->attempt('ada@example.com', 'Directory-Pass-1')->isOK());
        $this->assertSame([], $this->directory->binds);
    }

    public function testRealConnectionRefusesPlaintextWithoutOptIn(): void
    {
        $config             = new AuthLdap();
        $config->encryption = 'none';
        $config->hosts      = ['127.0.0.1'];

        $this->expectExceptionMessage('Refusing a plaintext LDAP connection');
        (new ExtLdapConnection($config))->connect();
    }

    public function testServiceAccountWithoutPasswordIsRefused(): void
    {
        $this->ldap->bindPassword = '';

        $this->assertFalse($this->attempt('ada@example.com', 'Directory-Pass-1')->isOK());
        $this->assertSame([], $this->directory->binds);
    }

    public function testLocalAccountsKeepTheirPasswordWithFallback(): void
    {
        $this->localUser('local@example.com');

        $this->assertTrue($this->attempt('local@example.com', 'Local-Pass-123')->isOK());
        $this->assertSame([], $this->directory->filters, 'The directory is not consulted for an unlinked local account.');
    }

    public function testDirectoryOnlyModeRefusesLocalPasswordsAndLinksMatchingEmail(): void
    {
        $this->ldap->fallbackToLocal = false;
        $this->localUser('local@example.com');
        $ada = $this->localUser('ada@example.com');

        $this->assertFalse($this->attempt('local@example.com', 'Local-Pass-123')->isOK());

        $this->assertTrue($this->attempt('ada@example.com', 'Directory-Pass-1')->isOK());
        $this->assertSame($ada->id, auth('session')->user()->id);
        $this->assertTrue(service('ldapAuthenticator')->isLdapManaged($ada));
    }

    public function testJitDoesNotHijackAnUnlinkedLocalAccount(): void
    {
        $this->localUser('ada@example.com', 'Local-Pass-123');

        // Fallback mode: the local password still works, the directory one does not.
        $this->assertFalse($this->attempt('ada@example.com', 'Directory-Pass-1')->isOK());
        $this->assertTrue($this->attempt('ada@example.com', 'Local-Pass-123')->isOK());
        $this->dontSeeInDatabase($this->tables['identities'], ['type' => IdentityType::LDAP->value]);
    }

    public function testUsernameLoginIsLookedUpToo(): void
    {
        $this->injectMockAttributes(['validFields' => ['email', 'username']]);
        Services::resetSingle('auth');
        $result = auth('session')->attempt(['username' => 'ada', 'password' => 'Directory-Pass-1']);

        $this->assertTrue($result->isOK(), (string) $result->reason());
    }
}
