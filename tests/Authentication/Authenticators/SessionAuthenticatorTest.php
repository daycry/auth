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

namespace Tests\Authentication\Authenticators;

use CodeIgniter\Config\Factories;
use CodeIgniter\Exceptions\LogicException;
use CodeIgniter\Test\Mock\MockEvents;
use Config\Services;
use Daycry\Auth\Authentication\Authentication;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Config\Auth;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\AuthenticationException;
use Daycry\Auth\Models\RememberModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Result;
use Tests\Support\DatabaseTestCase;
use Tests\Support\FakeUser;
use Tests\Support\ListensToEvents;

/**
 * @internal
 */
final class SessionAuthenticatorTest extends DatabaseTestCase
{
    use ListensToEvents;
    use FakeUser;

    private Session $auth;

    protected function setUp(): void
    {
        parent::setUp();

        $config = new Auth();
        $auth   = new Authentication($config);
        $auth->setProvider(model(UserModel::class));

        /** @var Session $authenticator */
        $authenticator = $auth->factory('session');
        $this->auth    = $authenticator;

        $events = new MockEvents();
        Services::injectMock('events', $events);

        $this->db->table($this->tables['identities'])->truncate();
    }

    public function testLoggedInFalse(): void
    {
        $this->assertFalse($this->auth->loggedIn());
    }

    public function testIdleTimeoutExpiresSessionAndClearsAuthenticationProof(): void
    {
        setting('Auth.sessionConfig', array_replace(setting('Auth.sessionConfig'), ['idleTimeout' => 60]));
        $_SESSION['user']['id'] = $this->user->id;
        session()->set('auth_session_started_at', time() - 100);
        session()->set('auth_last_activity_at', time() - 61);
        session()->set(Session::AUTHENTICATED_AT_KEY, time() - 100);
        session()->set('auth_mfa_user', $this->user->id);

        $this->assertFalse($this->auth->loggedIn());
        $this->assertNull(session('user'));
        $this->assertNull(session(Session::AUTHENTICATED_AT_KEY));
        $this->assertNull(session('auth_mfa_user'));
    }

    public function testAbsoluteTimeoutIsNotExtendedByActivity(): void
    {
        setting('Auth.sessionConfig', array_replace(setting('Auth.sessionConfig'), ['absoluteTimeout' => 120]));
        $_SESSION['user']['id'] = $this->user->id;
        session()->set('auth_session_started_at', time() - 121);
        session()->set('auth_last_activity_at', time());

        $this->assertFalse($this->auth->loggedIn());
    }

    public function testActiveSessionUpdatesActivityWithoutMovingStart(): void
    {
        setting('Auth.sessionConfig', array_replace(setting('Auth.sessionConfig'), ['idleTimeout' => 60]));
        $_SESSION['user']['id'] = $this->user->id;
        $started                = time() - 100;
        session()->set('auth_session_started_at', $started);
        session()->set('auth_last_activity_at', time() - 20);

        $this->assertTrue($this->auth->loggedIn());
        $this->assertSame($started, session('auth_session_started_at'));
        $this->assertGreaterThanOrEqual(time() - 1, session('auth_last_activity_at'));
    }

    public function testRememberMeCannotRestartAnExpiredAbsoluteLifetime(): void
    {
        setting('Auth.sessionConfig', array_replace(setting('Auth.sessionConfig'), ['absoluteTimeout' => 60]));
        unset($_SESSION['user']);
        model(RememberModel::class)->rememberUser($this->user, 'old-absolute', hash('sha256', 'valid-proof'), date('Y-m-d H:i:s', time() + 3600));
        $this->db->table($this->tables['remember_tokens'])->where('selector', 'old-absolute')->update(['created_at' => date('Y-m-d H:i:s', time() - 120)]);
        $cookies                                                      = (array) service('request')->getCookie();
        $cookies[setting('Auth.sessionConfig')['rememberCookieName']] = 'old-absolute:valid-proof';
        service('request')->setGlobal('cookie', $cookies);

        $this->assertFalse($this->auth->loggedIn());
        $this->assertNull(model(RememberModel::class)->getRememberToken('old-absolute'));
    }

    public function testLoggedInTrue(): void
    {
        $_SESSION['user']['id'] = $this->user->id;

        $this->assertTrue($this->auth->loggedIn());

        $authUser = $this->auth->getUser();
        $this->assertInstanceOf(User::class, $authUser);
        $this->assertSame($this->user->id, $authUser->id);
    }

    public function testLoggedInAsDeletedUserWithSessionData(): void
    {
        $_SESSION['user']['id'] = $this->user->id;

        // Delete the user.
        $users = model(UserModel::class);
        $users->delete($this->user->id);

        $loggedIn = $this->auth->loggedIn();

        $this->assertFalse($loggedIn);
        $this->assertNull(session()->get('user'));
    }

    public function testLoggedInWithRememberCookie(): void
    {
        unset($_SESSION['user']);
        // Set Cookie.prefix
        $cookiePrefix = 'prefix_';
        setting('Cookie.prefix', $cookiePrefix);

        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);

        // Insert remember-me token.
        /** @var RememberModel $rememberModel */
        $rememberModel = model(RememberModel::class);
        $selector      = 'selector';
        $validator     = 'validator';
        $expires       = date('Y-m-d H:i:s', time() + setting('Auth.sessionConfig')['rememberLength']);
        $rememberModel->rememberUser($this->user, $selector, hash('sha256', $validator), $expires);

        // Set Cookie value for remember-me.
        // Use the Superglobals service so CI4's request cache reads the cookie correctly.
        $token      = $selector . ':' . $validator;
        $cookieName = $cookiePrefix . setting('Auth.sessionConfig')['rememberCookieName'];
        service('superglobals')->setCookie($cookieName, $token);

        $this->assertTrue($this->auth->loggedIn());

        $authUser = $this->auth->getUser();

        $this->assertInstanceOf(User::class, $authUser);
        $this->assertSame($this->user->id, $authUser->id);

        // A remember-me auto-login is not an interactive sign-in.
        $this->assertNull(session(Session::AUTHENTICATED_AT_KEY));

        // Clean up: remove cookie and forget prefix setting.
        service('superglobals')->unsetCookie($cookieName);
        setting()->forget('Cookie.prefix');
    }

    public function testInteractiveLoginStampsAuthenticatedAt(): void
    {
        $this->assertNull(session(Session::AUTHENTICATED_AT_KEY));

        $this->auth->login($this->user);

        $stamp = session()->get(Session::AUTHENTICATED_AT_KEY);
        $this->assertIsInt($stamp);
        $this->assertLessThanOrEqual(2, abs(time() - $stamp));
    }

    public function testRememberCookieDoesNotSignInABannedUser(): void
    {
        unset($_SESSION['user']);

        /** @var RememberModel $rememberModel */
        $rememberModel = model(RememberModel::class);
        $expires       = date('Y-m-d H:i:s', time() + setting('Auth.sessionConfig')['rememberLength']);
        $rememberModel->rememberUser($this->user, 'selector', hash('sha256', 'validator'), $expires);
        service('superglobals')->setCookie('remember', 'selector:validator');

        // Banned behind ban()'s back (e.g. a direct status update).
        model(UserModel::class)->update($this->user->id, ['status' => 'banned']);

        $this->assertFalse($this->auth->loggedIn());
    }

    public function testBanPurgesRememberMeTokens(): void
    {
        /** @var RememberModel $rememberModel */
        $rememberModel = model(RememberModel::class);
        $expires       = date('Y-m-d H:i:s', time() + setting('Auth.sessionConfig')['rememberLength']);
        $rememberModel->rememberUser($this->user, 'selector', hash('sha256', 'validator'), $expires);

        $this->user->ban();

        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);
    }

    public function testLoggedInAsDeletedUserWithRememberCookie(): void
    {
        unset($_SESSION['user']);

        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);

        // Insert remember-me token.
        /** @var RememberModel $rememberModel */
        $rememberModel = model(RememberModel::class);
        $selector      = 'selector';
        $validator     = 'validator';
        $expires       = date('Y-m-d H:i:s', time() + setting('Auth.sessionConfig')['rememberLength']);
        $rememberModel->rememberUser($this->user, $selector, hash('sha256', $validator), $expires);

        // Set Cookie value for remember-me.
        $token = $selector . ':' . $validator;
        service('superglobals')->setCookie('remember', $token);

        // Delete the user.
        $users = model(UserModel::class);
        $users->delete($this->user->id);

        $loggedIn = $this->auth->loggedIn();

        $this->assertFalse($loggedIn);
    }

    public function testLoginNoRemember(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);

        $this->auth->login($this->user);

        $this->assertSame($this->user->id, $_SESSION['user']['id']);

        $this->dontSeeInDatabase($this->tables['remember_tokens'], [
            'user_id' => $this->user->id,
        ]);
    }

    public function testLoginWithRemember(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);

        $this->auth->remember()->login($this->user);

        $this->assertSame($this->user->id, $_SESSION['user']['id']);

        $this->seeInDatabase($this->tables['remember_tokens'], [
            'user_id' => $this->user->id,
        ]);

        // Cookie should have been set
        $response = service('response');
        $this->assertNotNull($response->getCookie('remember'));
    }

    public function testLogout(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);
        $this->auth->remember()->login($this->user);

        $this->seeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);

        $this->auth->logout();

        $this->assertArrayNotHasKey('user', $_SESSION);
        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);
    }

    public function testLoginAndLogoutUseTheConfiguredSessionField(): void
    {
        setting('Auth.sessionConfig', array_replace(setting('Auth.sessionConfig'), ['field' => 'signed_in_user']));
        session()->set('signed_in_user', ['app_context' => 'retained', 'auth_action_message' => 'stale']);

        $this->auth->login($this->user);

        $this->assertSame(['app_context' => 'retained', 'id' => $this->user->id], session('signed_in_user'));
        $this->assertNull(session('user'));
        $this->assertTrue($this->auth->loggedIn());

        $this->auth->logout();

        $this->assertNull(session('signed_in_user'));
        $this->assertFalse($this->auth->loggedIn());
    }

    public function testLogoutOnlyLogoutCalled(): void
    {
        $_SESSION['user']['id'] = $this->user->id;

        $this->auth->logout();

        $this->assertArrayNotHasKey('user', $_SESSION);
    }

    public function testLoginByIdBadUser(): void
    {
        $this->expectException(AuthenticationException::class);
        $this->expectExceptionMessage(lang('Auth.invalidUser'));

        $this->auth->loginById(123);
    }

    public function testLoginById(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);

        $this->auth->loginById($this->user->id);

        $this->assertSame($this->user->id, $_SESSION['user']['id']);

        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);
    }

    public function testLoginByIdRemember(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);

        $this->auth->remember()->loginById($this->user->id);

        $this->assertSame($this->user->id, $_SESSION['user']['id']);

        $this->seeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);
    }

    public function testForgetCurrentUser(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, ['email' => 'foo@example.com', 'password' => 'secret']);
        $this->auth->remember()->loginById($this->user->id);
        $this->assertSame($this->user->id, $_SESSION['user']['id']);

        $this->seeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);

        $this->auth->forget();

        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);
    }

    public function testForgetAnotherUser(): void
    {
        fake(RememberModel::class, ['user_id' => $this->user->id]);

        $this->seeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);

        $this->auth->forget($this->user);

        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->user->id]);
    }

    public function testCheckNoPassword(): void
    {
        $result = $this->auth->check([
            'email' => 'johnsmith@example.com',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.badAttempt'), $result->reason());
    }

    public function testCheckCannotFindUser(): void
    {
        $result = $this->auth->check([
            'email'    => 'johnsmith@example.com',
            'password' => 'secret',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.badAttempt'), $result->reason());
    }

    public function testCheckBadPassword(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, [
            'email'    => 'foo@example.com',
            'password' => 'secret123',
        ]);

        $result = $this->auth->check([
            'email'    => $this->user->email,
            'password' => 'secret',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.invalidPassword'), $result->reason());
    }

    public function testCheckSuccess(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, [
            'email'    => 'foo@example.com',
            'password' => 'secret123',
        ]);

        $before = session()->get();
        $result = $this->auth->check([
            'email'    => $this->user->email,
            'password' => 'secret123',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isOK());

        $foundUser = $result->extraInfo();
        $this->assertSame($this->user->id, $foundUser->id);
        $this->assertSame($before, session()->get());
    }

    public function testCheckRefusesAUserWithoutLocalPasswordCredentials(): void
    {
        $result = $this->auth->check([
            'username' => $this->user->username,
            'password' => 'secret123',
        ]);

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.invalidPassword'), $result->reason());
    }

    public function testCheckRefusesAnArrayPassword(): void
    {
        $result = $this->auth->check([
            'username' => $this->user->username,
            'password' => ['secret123'],
        ]);

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.badAttempt'), $result->reason());
    }

    public function testAttemptCannotFindUser(): void
    {
        $result = $this->auth->attempt([
            'email'    => 'johnsmith@example.com',
            'password' => 'secret',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.badAttempt'), $result->reason());

        // A login attempt should have always been recorded
        $this->seeInDatabase($this->tables['logins'], [
            'identifier' => 'johnsmith@example.com',
            'success'    => 0,
        ]);
    }

    public function testAttemptWithoutIdentifierFieldFailsInsteadOfThrowing(): void
    {
        $result = $this->auth->attempt(['password' => 'secret']);

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('Auth.badAttempt'), $result->reason());

        // Nothing to record the attempt against.
        $this->seeNumRecords(0, $this->tables['logins'], []);
    }

    public function testFailedAttemptFiresFailedLoginWithoutThePassword(): void
    {
        $received = null;
        $this->listen('failedLogin', static function (array $credentials) use (&$received): void {
            $received = $credentials;
        });

        try {
            $this->auth->attempt(['email' => 'nobody@example.com', 'password' => 'secret']);
        } finally {
            $this->stopListening();
        }

        $this->assertSame(['email' => 'nobody@example.com'], $received);
    }

    public function testHasActionWithUnknownUserIdIsFalse(): void
    {
        $this->assertFalse($this->auth->hasAction(999999));
    }

    public function testAttemptSuccess(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, [
            'email'    => 'foo@example.com',
            'password' => 'secret123',
        ]);

        $this->assertArrayNotHasKey('user', $_SESSION);

        $result = $this->auth->attempt([
            'email'    => $this->user->email,
            'password' => 'secret123',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isOK());

        $foundUser = $result->extraInfo();
        $this->assertSame($this->user->id, $foundUser->id);

        $this->assertArrayHasKey('id', $_SESSION['user']);
        $this->assertSame($this->user->id, $_SESSION['user']['id']);

        // A login attempt should have been recorded
        $this->seeInDatabase($this->tables['logins'], [
            'identifier' => $this->user->email,
            'success'    => 1,
        ]);
    }

    public function testAttemptUserHavingSessionDataAttemptsAgain(): void
    {
        $_SESSION['user']['id'] = '999';

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage(
            'The user has User Info in Session, so already logged in or in pending login state.',
        );

        model(UserIdentityModel::class)->createEmailIdentity($this->user, [
            'email'    => 'foo@example.com',
            'password' => 'secret123',
        ]);

        $this->auth->attempt([
            'email'    => $this->user->email,
            'password' => 'secret123',
        ]);
    }

    public function testAttemptCaseInsensitive(): void
    {
        model(UserIdentityModel::class)->createEmailIdentity($this->user, [
            'email'    => 'FOO@example.com',
            'password' => 'secret123',
        ]);

        $this->assertArrayNotHasKey('user', $_SESSION);

        $result = $this->auth->attempt([
            'email'    => 'foo@example.COM',
            'password' => 'secret123',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isOK());

        $foundUser = $result->extraInfo();
        $this->assertSame($this->user->id, $foundUser->id);

        $this->assertArrayHasKey('id', $_SESSION['user']);
        $this->assertSame($this->user->id, $_SESSION['user']['id']);

        // A login attempt should have been recorded
        $this->seeInDatabase($this->tables['logins'], [
            'identifier' => 'foo@example.COM',
            'success'    => 1,
        ]);
    }

    public function testAttemptUsernameOnly(): void
    {
        // Update our auth config to use the username as a valid field for login.
        // It is commented out by default.
        /** @var Auth $config */
        $config              = config('Auth');
        $config->validFields = ['email', 'username'];
        Factories::injectMock('config', 'Auth', $config);

        /** @var User $user */
        $user = fake(UserModel::class, ['username' => 'foorog']);
        model(UserIdentityModel::class)->createEmailIdentity($user, [
            'email'    => 'FOO@example.com',
            'password' => 'secret123',
        ]);

        $this->assertArrayNotHasKey('user', $_SESSION);

        $result = $this->auth->attempt([
            'username' => 'fooROG',
            'password' => 'secret123',
        ]);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isOK());

        $foundUser = $result->extraInfo();
        $this->assertSame($user->id, $foundUser->id);

        $this->assertArrayHasKey('id', $_SESSION['user']);
        $this->assertSame($user->id, $_SESSION['user']['id']);

        // A login attempt should have been recorded
        $this->seeInDatabase($this->tables['logins'], [
            'identifier' => 'fooROG',
            'success'    => 1,
        ]);
    }

    /**
     * Test that any field within the user table can be used as the
     * login identifier.
     *
     * @see https://github.com/codeigniter4/shield/issues/334
     */
    public function testAttemptCustomField(): void
    {
        // We don't need email, but do need a password set....
        model(UserIdentityModel::class)->createEmailIdentity($this->user, [
            'email'    => $this->db->getPlatform() === 'OCI8' ? ' ' : '',
            'password' => 'secret123',
        ]);

        // We don't have any custom fields in the User model, so we'll
        // just use the status field to represent an employoee ID
        model(UserModel::class)->set('status', '12345')->update($this->user->id);

        // Update our auth config to use the status field as a valid field for login
        /** @var Auth $config */
        $config              = config('Auth');
        $config->validFields = ['email', 'status'];
        Factories::injectMock('config', 'Auth', $config);

        // Should block it
        $result = $this->auth->attempt(['status' => 'abcde', 'password' => 'secret123']);

        $this->assertFalse($result->isOK());

        $this->seeInDatabase($this->tables['logins'], [
            'id_type'    => 'status',
            'identifier' => 'abcde',
            'success'    => 0,
        ]);

        $result = $this->auth->attempt(['status' => '12345', 'password' => 'secret123']);

        $this->assertTrue($result->isOK());

        $this->seeInDatabase($this->tables['logins'], [
            'id_type'    => 'status',
            'identifier' => '12345',
            'success'    => 1,
        ]);
    }
}
