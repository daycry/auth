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

namespace Tests\Services;

use CodeIgniter\Config\Services;
use CodeIgniter\Test\Mock\MockEvents;
use Daycry\Auth\Config\AuthSecurity;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Interfaces\SmsTwoFactorInterface;
use Daycry\Auth\Libraries\NullSmsSender;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Tests\Support\CapturingSmsSender;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class SmsTwoFactorTest extends DatabaseTestCase
{
    private const PHONE = '+34600111222';

    private CapturingSmsSender $sender;
    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        Services::injectMock('events', new MockEvents());
        $this->injectMockAttributesSecurity(['smsTwoFactorEnabled' => true]);
        $this->sender = CapturingSmsSender::install();
        $this->user   = fake(UserModel::class, ['username' => 'texter']);
    }

    private function sms(): SmsTwoFactorInterface
    {
        return service('smsTwoFactor');
    }

    private function enroll(User $user, string $phone = self::PHONE): void
    {
        $this->assertTrue($this->sms()->startEnrollment($user, $phone)->isOK());
        $this->assertTrue($this->sms()->confirmEnrollment($user, $this->sender->lastCode())->isOK());
    }

    private function rewindThrottle(): void
    {
        $this->injectMockAttributesSecurity(['smsResendThrottle' => 0]);
    }

    public function testDisabledByDefault(): void
    {
        $this->assertFalse((new AuthSecurity())->smsTwoFactorEnabled);
        $this->assertInstanceOf(NullSmsSender::class, service('smsSender', false));
    }

    public function testPhoneNormalizationAndMasking(): void
    {
        $this->assertSame('+34600111222', $this->sms()->normalizePhone(' +34 600-111 (222) '));
        $this->assertSame('+34600111222', $this->sms()->normalizePhone('0034600111222'));
        $this->assertNull($this->sms()->normalizePhone('600111222'));
        $this->assertNull($this->sms()->normalizePhone('+0600111222'));
        $this->assertNull($this->sms()->normalizePhone('+34abc'));
        $this->assertNull($this->sms()->normalizePhone('+' . str_repeat('1', 40)));
        $this->assertSame('+34*******22', $this->sms()->mask('+34600111222'));
    }

    public function testEnrollmentTextsACodeAndStoresThePhoneEncrypted(): void
    {
        $result = $this->sms()->startEnrollment($this->user, '+34 600 111 222');

        $this->assertTrue($result->isOK());
        $this->assertCount(1, $this->sender->sent);
        $this->assertSame(self::PHONE, $this->sender->sent[0]['to']);
        $this->assertMatchesRegularExpression('/\A\d{6}\z/', $this->sender->lastCode());
        $this->assertSame(self::PHONE, $this->sms()->pendingPhone($this->user));
        $this->assertFalse($this->sms()->hasVerifiedPhone($this->user));

        $row = model(UserIdentityModel::class)->where('type', IdentityType::PHONE->value)->first();
        $this->assertStringNotContainsString('600111222', (string) $row->secret);
        $this->assertStringNotContainsString($this->sender->lastCode(), (string) $row->secret2);
    }

    public function testConfirmingTheCodeVerifiesThePhoneOnce(): void
    {
        $this->sms()->startEnrollment($this->user, self::PHONE);
        $code = $this->sender->lastCode();

        $this->assertFalse($this->sms()->confirmEnrollment($this->user, $code === '000000' ? '000001' : '000000')->isOK());
        $this->assertTrue($this->sms()->confirmEnrollment($this->user, $code)->isOK());
        $this->assertTrue($this->sms()->hasVerifiedPhone($this->user));
        $this->assertSame(self::PHONE, $this->sms()->verifiedPhone($this->user));
        $this->assertNull($this->sms()->pendingPhone($this->user));
        $this->assertTrue($this->user->hasSmsTwoFactor());
        $this->assertSame('+34*******22', $this->user->maskedSmsPhone());
        $this->seeInDatabase($this->tables['audit_logs'], ['user_id' => $this->user->id, 'event_type' => 'phone.verified']);

        // Single use: the pending row is gone.
        $this->assertFalse($this->sms()->confirmEnrollment($this->user, $code)->isOK());
    }

    public function testExpiredCodeIsRejected(): void
    {
        $this->sms()->startEnrollment($this->user, self::PHONE);
        model(UserIdentityModel::class)->builder()->where('type', IdentityType::PHONE->value)
            ->update(['expires' => date('Y-m-d H:i:s', time() - 1)]);

        $this->assertFalse($this->sms()->confirmEnrollment($this->user, $this->sender->lastCode())->isOK());
    }

    public function testCodeDiesAfterTheMaximumAttempts(): void
    {
        $this->injectMockAttributesSecurity(['smsCodeMaxAttempts' => 2]);
        $this->sms()->startEnrollment($this->user, self::PHONE);
        $code  = $this->sender->lastCode();
        $wrong = $code === '111111' ? '222222' : '111111';

        $this->assertFalse($this->sms()->confirmEnrollment($this->user, $wrong)->isOK());
        $this->assertFalse($this->sms()->confirmEnrollment($this->user, $wrong)->isOK());
        $this->assertFalse($this->sms()->confirmEnrollment($this->user, $code)->isOK());
    }

    public function testResendIsThrottledAndCapped(): void
    {
        $this->sms()->startEnrollment($this->user, self::PHONE);

        $tooSoon = $this->sms()->resendEnrollmentCode($this->user);
        $this->assertFalse($tooSoon->isOK());
        $this->assertStringContainsString('seconds', (string) $tooSoon->reason());

        $this->rewindThrottle();
        $this->injectMockAttributesSecurity(['smsMaxSendsPerHour' => 3]);
        $this->assertTrue($this->sms()->resendEnrollmentCode($this->user)->isOK());
        $this->assertTrue($this->sms()->resendEnrollmentCode($this->user)->isOK());
        $capped = $this->sms()->resendEnrollmentCode($this->user);
        $this->assertSame(lang('AuthFactors.smsTooManyCodes'), $capped->reason());

        // Replacing the number does not reset the hourly counter.
        $this->assertSame(lang('AuthFactors.smsTooManyCodes'), $this->sms()->startEnrollment($this->user, '+34600999888')->reason());
        $this->assertCount(3, $this->sender->sent);
    }

    public function testOnlyTheLatestCodeIsValid(): void
    {
        $this->rewindThrottle();
        $this->sms()->startEnrollment($this->user, self::PHONE);
        $first = $this->sender->lastCode();
        $this->sms()->resendEnrollmentCode($this->user);
        $second = $this->sender->lastCode();

        if ($first !== $second) {
            $this->assertFalse($this->sms()->confirmEnrollment($this->user, $first)->isOK());
        }
        $this->assertTrue($this->sms()->confirmEnrollment($this->user, $second)->isOK());
    }

    public function testTransportFailureIsReportedAndVoidsTheCode(): void
    {
        Services::injectMock('smsSender', new NullSmsSender());

        $result = $this->sms()->startEnrollment($this->user, self::PHONE);

        $this->assertFalse($result->isOK());
        $this->assertSame(lang('AuthFactors.smsSendFailed'), $result->reason());
        $this->assertFalse($this->sms()->confirmEnrollment($this->user, '123456')->isOK());
    }

    public function testInvalidPhoneIsRefusedWithoutSending(): void
    {
        $result = $this->sms()->startEnrollment($this->user, '12345');

        $this->assertSame(lang('AuthFactors.smsInvalidPhone'), $result->reason());
        $this->assertSame([], $this->sender->sent);
    }

    public function testReplacingKeepsTheVerifiedPhoneUntilTheNewOneIsConfirmed(): void
    {
        $this->rewindThrottle();
        $this->enroll($this->user);

        $this->sms()->startEnrollment($this->user, '+34600999888');
        $this->assertSame(self::PHONE, $this->sms()->verifiedPhone($this->user));
        $this->assertSame('+34600999888', $this->sms()->pendingPhone($this->user));

        $this->sms()->confirmEnrollment($this->user, $this->sender->lastCode());
        $this->assertSame('+34600999888', $this->sms()->verifiedPhone($this->user));
        $this->assertSame(1, model(UserIdentityModel::class)->where('type', IdentityType::PHONE->value)->countAllResults());
    }

    public function testCodesAreBoundToTheirUser(): void
    {
        $this->rewindThrottle();
        $other = fake(UserModel::class, ['username' => 'other']);
        $this->sms()->startEnrollment($this->user, self::PHONE);
        $this->sms()->startEnrollment($other, '+34600999888');

        if ($this->codeOf(0) !== $this->codeOf(1)) {
            $this->assertFalse($this->sms()->confirmEnrollment($other, $this->codeOf(0))->isOK());
        }
        $this->assertTrue($this->sms()->confirmEnrollment($this->user, $this->codeOf(0))->isOK());
    }

    public function testRemovePhoneDeletesEverything(): void
    {
        $this->enroll($this->user);
        $this->sms()->createLoginChallenge($this->user, 'pending');

        $this->sms()->removePhone($this->user);

        $this->assertFalse($this->sms()->hasVerifiedPhone($this->user));
        $this->dontSeeInDatabase($this->tables['identities'], ['user_id' => $this->user->id, 'type' => IdentityType::PHONE->value]);
        $this->dontSeeInDatabase($this->tables['identities'], ['user_id' => $this->user->id, 'type' => IdentityType::SMS_2FA->value]);
        $this->seeInDatabase($this->tables['audit_logs'], ['user_id' => $this->user->id, 'event_type' => 'phone.removed']);
    }

    public function testPhoneCountsAsAFactorOnlyWhileEnabled(): void
    {
        $this->enroll($this->user);
        $this->assertTrue(service('mfaPolicy')->hasFactor($this->user));

        $this->injectMockAttributesSecurity(['smsTwoFactorEnabled' => false]);
        $this->assertFalse($this->user->hasSmsTwoFactor());
        $this->assertFalse(service('mfaPolicy')->hasFactor($this->user));
    }

    public function testExportMasksThePhoneAndAnonymizerRemovesIt(): void
    {
        $this->enroll($this->user);

        $export  = service('userDataExporter')->export($this->user);
        $encoded = json_encode($export, JSON_THROW_ON_ERROR);
        $phones  = array_values(array_filter($export['identities'], static fn (array $i): bool => $i['type'] === 'phone'));

        $this->assertSame('+34*******22', $phones[0]['secret']);
        $this->assertStringNotContainsString('600111222', $encoded);

        service('userAnonymizer')->anonymize($this->user);
        $this->dontSeeInDatabase($this->tables['identities'], ['user_id' => $this->user->id, 'type' => IdentityType::PHONE->value]);
    }

    private function codeOf(int $index): string
    {
        return preg_match('/\b(\d{6})\b/', $this->sender->sent[$index]['message'], $m) === 1 ? $m[1] : '';
    }
}
