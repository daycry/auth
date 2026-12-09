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
use CodeIgniter\HTTP\RedirectResponse;
use CodeIgniter\Test\Mock\MockEvents;
use Daycry\Auth\Authentication\Actions\AbstractAction;
use Daycry\Auth\Authentication\Actions\Sms2FA;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Models\DeviceSessionModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Tests\Support\CapturingSmsSender;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class Sms2FATest extends DatabaseTestCase
{
    private CapturingSmsSender $sender;
    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        Services::injectMock('events', new MockEvents());
        $routes = Services::routes();
        auth()->routes($routes);
        Services::injectMock('routes', $routes);

        $this->injectMockAttributesSecurity(['smsTwoFactorEnabled' => true]);
        $this->sender = CapturingSmsSender::install();

        $this->user = $this->enrolledUser('alice', '+34600111222');
    }

    protected function tearDown(): void
    {
        unset($_SESSION['user']);
        service('superglobals')->unsetCookie(AbstractAction::TRUSTED_DEVICE_COOKIE);

        parent::tearDown();
    }

    private function enrolledUser(string $name, string $phone): User
    {
        $user = fake(UserModel::class, ['username' => $name]);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => $name . '@example.com', 'password' => 'Secret-Pass-123']);
        service('smsTwoFactor')->startEnrollment($user, $phone);
        service('smsTwoFactor')->confirmEnrollment($user, $this->sender->lastCode());
        $this->sender->sent = [];

        return model(UserModel::class)->findById($user->id);
    }

    private function pending(User $user): void
    {
        (new Sms2FA())->createIdentity($user);
        $_SESSION['user'] = ['id' => $user->id, 'auth_action' => Sms2FA::class, 'auth_action_message' => 'pending'];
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

    public function testNoChallengeWhileDisabled(): void
    {
        $this->injectMockAttributesSecurity(['smsTwoFactorEnabled' => false]);

        $this->assertSame('', (new Sms2FA())->createIdentity($this->user));
    }

    public function testNoChallengeWithoutAVerifiedPhone(): void
    {
        $bob = fake(UserModel::class, ['username' => 'bob']);
        service('smsTwoFactor')->startEnrollment($bob, '+34600999888'); // pending only

        $this->assertSame('', (new Sms2FA())->createIdentity($bob));
    }

    public function testChallengeForAnEnrolledUser(): void
    {
        $this->assertSame('sms', (new Sms2FA())->createIdentity($this->user));
        $this->seeInDatabase($this->tables['identities'], ['user_id' => $this->user->id, 'type' => IdentityType::SMS_2FA->value]);
        $this->assertSame([], $this->sender->sent, 'No SMS before the user asks for it.');
    }

    public function testShowMasksThePhone(): void
    {
        $this->pending($this->user);

        $html = (new Sms2FA())->show();

        $this->assertStringContainsString('+34*******22', $html);
        $this->assertStringNotContainsString('600111222', $html);
    }

    public function testHandleTextsACodeAndVerifyCompletesTheLoginWithAnMfaProof(): void
    {
        $this->pending($this->user);

        (new Sms2FA())->handle($this->post([]));
        $this->assertCount(1, $this->sender->sent);
        $this->assertSame('+34600111222', $this->sender->sent[0]['to']);

        $response = (new Sms2FA())->verify($this->post(['token' => $this->sender->lastCode()]));

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertTrue(auth('session')->loggedIn());
        $this->assertSame((string) $this->user->id, (string) session('auth_mfa_user'));
        $this->dontSeeInDatabase($this->tables['identities'], ['user_id' => $this->user->id, 'type' => IdentityType::SMS_2FA->value]);
    }

    public function testWrongCodeFailsAndCountsTowardsTheLockout(): void
    {
        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));
        $wrong = $this->sender->lastCode() === '123456' ? '654321' : '123456';

        $response = (new Sms2FA())->verify($this->post(['token' => $wrong]));

        $this->assertIsString($response);
        $this->assertFalse(auth('session')->loggedIn());
        $this->seeInDatabase($this->tables['users'], ['id' => $this->user->id, 'failed_login_count' => 1]);
    }

    public function testAnotherUsersCodeIsRejected(): void
    {
        $bob = $this->enrolledUser('bob', '+34600999888');
        $this->pending($bob);
        (new Sms2FA())->handle($this->post([]));
        $bobCode = $this->sender->lastCode();

        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));

        if ($bobCode !== $this->sender->lastCode()) {
            (new Sms2FA())->verify($this->post(['token' => $bobCode]));
            $this->assertFalse(auth('session')->loggedIn());
        } else {
            $this->markTestSkipped('Both random codes collided.');
        }
    }

    public function testResendIsThrottled(): void
    {
        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));
        (new Sms2FA())->handle($this->post([]));

        $this->assertCount(1, $this->sender->sent);
        $this->assertStringContainsString('seconds', (string) session('error'));
    }

    public function testANewLoginDoesNotResetTheSendLimits(): void
    {
        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));

        // Signing in again (new challenge) must keep the throttle.
        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));

        $this->assertCount(1, $this->sender->sent);

        // ...and the hourly cap.
        $this->injectMockAttributesSecurity(['smsResendThrottle' => 0, 'smsMaxSendsPerHour' => 2]);
        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));
        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));

        $this->assertCount(2, $this->sender->sent);
        $this->assertSame(lang('AuthFactors.smsTooManyCodes'), session('error'));
    }

    public function testDisablingTheFeatureMidChallengeRefusesTheCode(): void
    {
        $this->pending($this->user);
        (new Sms2FA())->handle($this->post([]));
        $this->injectMockAttributesSecurity(['smsTwoFactorEnabled' => false]);

        (new Sms2FA())->verify($this->post(['token' => $this->sender->lastCode()]));

        $this->assertFalse(auth('session')->loggedIn());
    }

    public function testTrustedDeviceSkipsTheSmsChallengeWhenListed(): void
    {
        $this->injectMockAttributesSecurity(['trustedDeviceActions' => ['sms_2fa']]);
        $model   = model(DeviceSessionModel::class);
        $session = $model->createSession($this->user, 'sid-sms', '10.0.0.1');
        $model->markTrusted((string) $session->uuid, 3600);
        service('superglobals')->setCookie(AbstractAction::TRUSTED_DEVICE_COOKIE, base64_encode(service('encrypter')->encrypt((string) $session->uuid)));

        $this->assertSame('', (new Sms2FA())->createIdentity($this->user));

        $bob = $this->enrolledUser('bob', '+34600999888');
        $this->assertSame('sms', (new Sms2FA())->createIdentity($bob));
    }
}
