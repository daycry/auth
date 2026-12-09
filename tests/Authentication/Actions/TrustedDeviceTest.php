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

namespace Tests\Authentication\Actions;

use CodeIgniter\Config\Services;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\I18n\Time;
use CodeIgniter\Test\Mock\MockEvents;
use Daycry\Auth\Authentication\Actions\AbstractAction;
use Daycry\Auth\Authentication\Actions\Email2FA;
use Daycry\Auth\Authentication\Actions\Totp2FA;
use Daycry\Auth\Authentication\Actions\Webauthn2FA;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\DeviceSessionModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Models\WebAuthnCredentialModel;
use Daycry\Auth\Services\AuditLogger;
use Tests\Support\DatabaseTestCase;

/**
 * "Trust this device" shared by every 2FA action (AbstractAction hooks).
 *
 * @internal
 */
final class TrustedDeviceTest extends DatabaseTestCase
{
    private const ALL_ACTIONS = ['totp', 'email_2fa', 'webauthn', 'sms_2fa'];

    private bool $startedSession = false;

    protected function setUp(): void
    {
        parent::setUp();

        Services::injectMock('events', new MockEvents());

        $routes = Services::routes();
        auth()->routes($routes);
        Services::injectMock('routes', $routes);
    }

    protected function tearDown(): void
    {
        service('superglobals')->unsetCookie(AbstractAction::TRUSTED_DEVICE_COOKIE);
        unset($_SESSION['user']);

        if ($this->startedSession) {
            @session_destroy();
            $this->startedSession = false;
        }

        parent::tearDown();
    }

    private function user(string $name): User
    {
        $user = fake(UserModel::class, ['username' => $name]);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => $name . '@example.com', 'password' => 'Secret-Pass-123']);

        return model(UserModel::class)->findById($user->id);
    }

    private function withTotp(User $user): User
    {
        $user->enableTotp('Test');
        $user->confirmTotp();

        return $user;
    }

    private function withPasskey(User $user): User
    {
        model(WebAuthnCredentialModel::class)->insert([
            'user_id'       => $user->id,
            'credential_id' => 'cred-' . $user->id,
            'credential'    => '{"x":1}',
            'sign_count'    => 0,
        ]);

        return $user;
    }

    /**
     * A trusted device session of $owner, and its cookie on the request.
     */
    private function trustedCookieOf(User $owner, int $lifetime = 3600): string
    {
        $model   = model(DeviceSessionModel::class);
        $session = $model->createSession($owner, 'sid-' . bin2hex(random_bytes(4)), '10.0.0.1');
        $model->markTrusted((string) $session->uuid, $lifetime);

        service('superglobals')->setCookie(
            AbstractAction::TRUSTED_DEVICE_COOKIE,
            base64_encode(service('encrypter')->encrypt((string) $session->uuid)),
        );

        return (string) $session->session_id;
    }

    private function trustAll(): void
    {
        $this->injectMockAttributesSecurity(['trustedDeviceActions' => self::ALL_ACTIONS]);
    }

    public function testDefaultsKeepTotpOnly(): void
    {
        $this->assertSame(['totp'], config('AuthSecurity')->trustedDeviceActions);
        $this->assertTrue(AbstractAction::trustedDeviceOffered('totp'));
        $this->assertFalse(AbstractAction::trustedDeviceOffered('email_2fa'));
        $this->assertFalse(AbstractAction::trustedDeviceOffered('webauthn'));
    }

    public function testTotpSkipsTheChallengeOnATrustedDeviceByDefault(): void
    {
        $user = $this->withTotp($this->user('alice'));
        $this->trustedCookieOf($user);

        $this->assertSame('', (new Totp2FA())->createIdentity($user));
    }

    public function testEmailAndPasskeyChallengesIgnoreTrustUnlessListed(): void
    {
        $user = $this->withPasskey($this->user('alice'));
        $this->trustedCookieOf($user);

        $this->assertNotSame('', (new Email2FA())->createIdentity($user));
        $this->assertNotSame('', (new Webauthn2FA())->createIdentity($user));
    }

    public function testEveryListedActionSkipsItsChallengeOnATrustedDevice(): void
    {
        $this->trustAll();
        $user = $this->withPasskey($this->withTotp($this->user('alice')));
        $this->trustedCookieOf($user);

        $this->assertSame('', (new Totp2FA())->createIdentity($user));
        $this->assertSame('', (new Email2FA())->createIdentity($user));
        $this->assertSame('', (new Webauthn2FA())->createIdentity($user));
        $this->dontSeeInDatabase($this->tables['identities'], ['user_id' => $user->id, 'type' => 'email_2fa']);
    }

    public function testAnotherAccountsTrustCookieNeverSkipsTheChallenge(): void
    {
        $this->trustAll();
        $alice = $this->withPasskey($this->withTotp($this->user('alice')));
        $bob   = $this->withPasskey($this->withTotp($this->user('bob')));
        $this->trustedCookieOf($alice);

        $this->assertNotSame('', (new Totp2FA())->createIdentity($bob));
        $this->assertNotSame('', (new Email2FA())->createIdentity($bob));
        $this->assertNotSame('', (new Webauthn2FA())->createIdentity($bob));
    }

    public function testRevokingTheDeviceSessionVoidsTheTrust(): void
    {
        $this->trustAll();
        $user = $this->withTotp($this->user('alice'));
        $sid  = $this->trustedCookieOf($user);

        model(DeviceSessionModel::class)->terminateSession($sid);

        $this->assertNotSame('', (new Totp2FA())->createIdentity($user));
        $this->assertNotSame('', (new Email2FA())->createIdentity($user));
    }

    public function testExpiredTrustIsIgnored(): void
    {
        $this->trustAll();
        $user = $this->withTotp($this->user('alice'));
        $this->trustedCookieOf($user);
        model(DeviceSessionModel::class)->builder()->update(['trusted_until' => Time::now()->subSeconds(5)->format('Y-m-d H:i:s')]);

        $this->assertNotSame('', (new Email2FA())->createIdentity($user));
    }

    public function testATamperedCookieIsIgnored(): void
    {
        $this->trustAll();
        $user = $this->withTotp($this->user('alice'));
        $this->trustedCookieOf($user);
        $cookie                      = base64_decode((string) service('superglobals')->cookie(AbstractAction::TRUSTED_DEVICE_COOKIE), true);
        $cookie[strlen($cookie) - 1] = chr(ord($cookie[strlen($cookie) - 1]) ^ 1);
        service('superglobals')->setCookie(AbstractAction::TRUSTED_DEVICE_COOKIE, base64_encode($cookie));

        $this->assertNotSame('', (new Email2FA())->createIdentity($user));
        $this->assertNotSame('', (new Totp2FA())->createIdentity($user));
    }

    public function testDisabledLifetimeDisablesTrustEverywhere(): void
    {
        $this->injectMockAttributesSecurity(['trustedDeviceActions' => self::ALL_ACTIONS, 'trustedDeviceLifetime' => 0]);
        $user = $this->withTotp($this->user('alice'));
        $this->trustedCookieOf($user);

        $this->assertNotSame('', (new Totp2FA())->createIdentity($user));
        $this->assertFalse(AbstractAction::trustedDeviceOffered('totp'));
    }

    public function testSkippingByTrustRecordsNoMfaProof(): void
    {
        $this->trustAll();
        $this->injectMockAttributes(['actions' => ['register' => null, 'login' => Email2FA::class]]);
        $user = $this->user('alice');
        $this->trustedCookieOf($user);

        auth('session')->getAuthenticator()->login($user);

        $this->assertTrue(auth('session')->loggedIn());
        $this->assertFalse(service('mfaPolicy')->verified($user));
    }

    public function testEmailChallengeTrustsTheDeviceWhenAsked(): void
    {
        $this->trustAll();
        $user = $this->user('alice');
        $sid  = $this->nativeDeviceSession($user);

        $code = (new Email2FA())->createIdentity($user);
        $this->pendingFor($user, Email2FA::class);

        (new Email2FA())->verify($this->post(['token' => $code, 'trust_device' => '1']));

        $this->assertTrustedSession($sid, $user, 'email_2fa');
    }

    public function testEmailChallengeDoesNotTrustWithoutTheCheckbox(): void
    {
        $this->trustAll();
        $user = $this->user('alice');
        $sid  = $this->nativeDeviceSession($user);

        $code = (new Email2FA())->createIdentity($user);
        $this->pendingFor($user, Email2FA::class);

        (new Email2FA())->verify($this->post(['token' => $code]));

        $this->assertNull(model(DeviceSessionModel::class)->findBySessionId($sid)->trusted_until);
    }

    public function testPasskeyRecoveryTrustsTheDeviceWhenAsked(): void
    {
        $this->trustAll();
        $user  = $this->withPasskey($this->user('alice'));
        $codes = $user->generateBackupCodes();
        $sid   = $this->nativeDeviceSession($user);

        (new Webauthn2FA())->createIdentity($user);
        $this->pendingFor($user, Webauthn2FA::class);

        (new Webauthn2FA())->verify($this->post(['recovery_code' => $codes[0], 'trust_device' => '1']));

        $this->assertTrustedSession($sid, $user, 'webauthn');
        // The challenge itself (not the trust) produced the MFA proof.
        $this->assertSame((string) $user->id, (string) session('auth_mfa_user'));
    }

    public function testUnlistedActionIgnoresTheCheckbox(): void
    {
        $user = $this->user('alice');
        $sid  = $this->nativeDeviceSession($user);

        $code = (new Email2FA())->createIdentity($user);
        $this->pendingFor($user, Email2FA::class);

        (new Email2FA())->verify($this->post(['token' => $code, 'trust_device' => '1']));

        $this->assertNull(model(DeviceSessionModel::class)->findBySessionId($sid)->trusted_until);
    }

    public function testViewsOfferTheCheckboxOnlyForListedActions(): void
    {
        $this->injectMockAttributesSecurity(['trustedDeviceActions' => ['email_2fa']]);
        $_SESSION['user'] = ['id' => 1];

        $email = view(setting('Auth.views')['action_email_2fa_verify']);
        $totp  = view(setting('Auth.views')['action_totp_2fa_verify']);

        $this->assertStringContainsString('name="trust_device"', $email);
        $this->assertStringContainsString(lang('AuthFactors.trustThisDevice', [30]), $email);
        $this->assertStringNotContainsString('name="trust_device"', $totp);
    }

    private function nativeDeviceSession(User $user): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
            $this->startedSession = true;
        }

        $sid = (string) session_id();
        $this->assertNotSame('', $sid, 'A native session id is required for this test.');
        model(DeviceSessionModel::class)->createSession($user, $sid, '10.0.0.1');

        return $sid;
    }

    private function pendingFor(User $user, string $actionClass): void
    {
        $_SESSION['user'] = ['id' => $user->id, 'auth_action' => $actionClass, 'auth_action_message' => 'pending'];
        Services::resetSingle('auth');
    }

    /**
     * @param array<string, string> $post
     */
    private function post(array $post): IncomingRequest
    {
        /** @var IncomingRequest $request */
        $request = service('request');
        $request->setGlobal('post', $post);

        return $request;
    }

    private function assertTrustedSession(string $sid, User $user, string $factor): void
    {
        $row = model(DeviceSessionModel::class)->findBySessionId($sid);
        $this->assertNotNull($row->trusted_until, 'The current device session must be trusted.');
        $this->assertNotNull(service('response')->getCookie(AbstractAction::TRUSTED_DEVICE_COOKIE));
        $this->seeInDatabase($this->tables['audit_logs'], [
            'user_id'    => $user->id,
            'event_type' => AuditLogger::EVENT_TRUSTED_DEVICE_ADDED,
        ]);
        $this->assertStringContainsString($factor, (string) $this->grabFromDatabase($this->tables['audit_logs'], 'metadata', ['user_id' => $user->id, 'event_type' => AuditLogger::EVENT_TRUSTED_DEVICE_ADDED]));
    }
}
