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

namespace Tests\Controllers\UserSecurity;

use CodeIgniter\Config\Services;
use CodeIgniter\Exceptions\PageNotFoundException;
use Daycry\Auth\Entities\User;
use Tests\Support\CapturingSmsSender;
use Tests\Support\SelfServiceTestCase;

/**
 * Self-service SMS phone enrolment (`sms` route group).
 *
 * @internal
 */
final class SmsPhoneTest extends SelfServiceTestCase
{
    private CapturingSmsSender $sender;

    protected function setUp(): void
    {
        parent::setUp();

        $this->sender = CapturingSmsSender::install();
    }

    private function enable(): void
    {
        $this->injectMockAttributesSecurity(['smsTwoFactorEnabled' => true]);

        $routes = service('routes');
        auth()->routes($routes);
        Services::injectMock('routes', $routes);
    }

    private function enrolled(User $user): User
    {
        service('smsTwoFactor')->startEnrollment($user, '+34600111222');
        service('smsTwoFactor')->confirmEnrollment($user, $this->sender->lastCode());

        return $user;
    }

    public function testRoutesAreNotRegisteredWhileDisabled(): void
    {
        $this->assertFalse(route_to('security-sms'));

        $this->expectException(PageNotFoundException::class);
        $this->signedInAs($this->userWithPassword())->get('account/security/phone');
    }

    public function testControllerRefusesWhileDisabledEvenIfRouted(): void
    {
        $this->enable();
        $user = $this->userWithPassword();
        $this->injectMockAttributesSecurity(['smsTwoFactorEnabled' => false]);

        $this->expectException(PageNotFoundException::class);
        $this->signedInAs($user)->get('account/security/phone');
    }

    public function testAddingAPhoneNeedsTheCurrentPassword(): void
    {
        $this->enable();
        $user = $this->userWithPassword();

        $this->signedInAs($user)->post('account/security/phone', [
            'phone'            => '+34600111222',
            'current_password' => 'wrong-password',
        ]);

        $this->assertSame(lang('Auth.changePasswordCurrentInvalid'), $this->flash('error'));
        $this->assertSame([], $this->sender->sent);
    }

    public function testEnrolmentFlowWithMaskedJson(): void
    {
        $this->enable();
        $user = $this->userWithPassword();

        $result = $this->signedInAs($user)->withHeaders(['Accept' => 'application/json'])->post('account/security/phone', [
            'phone'            => '+34600111222',
            'current_password' => self::PASSWORD,
        ]);

        $result->assertStatus(200);
        $json = json_decode($result->getJSON(), true);
        $this->assertSame('+34*******22', $json['pendingPhone']);
        $this->assertStringNotContainsString('600111222', (string) $result->getJSON());
        $this->assertCount(1, $this->sender->sent);

        $this->withSession();
        $result = $this->withHeaders(['Accept' => 'application/json'])->post('account/security/phone/verify', ['code' => $this->sender->lastCode()]);

        $result->assertStatus(200);
        $json = json_decode($result->getJSON(), true);
        $this->assertSame('+34*******22', $json['verifiedPhone']);
        $this->assertNull($json['pendingPhone']);
        $this->assertTrue($user->hasSmsTwoFactor());
    }

    public function testWrongCodeIsRefusedAndCounted(): void
    {
        $this->enable();
        $user = $this->userWithPassword();
        service('smsTwoFactor')->startEnrollment($user, '+34600111222');
        $wrong = $this->sender->lastCode() === '123456' ? '654321' : '123456';

        $this->signedInAs($user)->post('account/security/phone/verify', ['code' => $wrong]);

        $this->assertSame(lang('AuthFactors.smsInvalidCode'), $this->flash('error'));
        $this->assertFalse($user->hasSmsTwoFactor());
        $this->seeInDatabase($this->tables['users'], ['id' => $user->id, 'failed_login_count' => 1]);
    }

    public function testViewShowsOnlyTheMaskedNumber(): void
    {
        $this->enable();
        $user = $this->enrolled($this->userWithPassword());

        $result = $this->signedInAs($user)->get('account/security/phone');

        $result->assertStatus(200);
        $result->assertSee('+34*******22');
        $result->assertDontSee('600111222');
    }

    public function testRemovingThePhone(): void
    {
        $this->enable();
        $user = $this->enrolled($this->userWithPassword());

        $this->signedInAs($user)->post('account/security/phone/remove', ['current_password' => self::PASSWORD]);

        $this->assertSame(lang('AuthFactors.smsPhoneRemoved'), $this->flash('message'), $this->errorHint());
        $this->assertFalse($user->hasSmsTwoFactor());
    }

    public function testCannotRemoveTheLastFactorUnderMandatoryMfa(): void
    {
        $this->enable();
        $user = $this->enrolled($this->userWithPassword());
        $this->injectMockAttributesSecurity(['mfaRequired' => true]);
        service('mfaPolicy')->markVerified($user);

        $this->signedInAs($user);
        service('mfaPolicy')->markVerified($user);
        $this->withSession();
        $this->post('account/security/phone/remove', ['current_password' => self::PASSWORD]);

        $this->assertSame(lang('Auth.mfaLastFactorRequired'), $this->flash('error'));
        $this->assertTrue($user->hasSmsTwoFactor());
    }

    public function testUnenrolledUserUnderMandatoryMfaCanReachPhoneEnrolment(): void
    {
        $this->enable();
        $this->injectMockAttributesSecurity(['mfaRequired' => true]);

        $result = $this->signedInAs($this->userWithPassword())->get('account/security/phone');

        $result->assertStatus(200);
        $result->assertSee(lang('AuthFactors.smsPhoneTitle'));
    }
}
