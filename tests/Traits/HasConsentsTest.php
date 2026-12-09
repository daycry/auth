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

namespace Tests\Traits;

use ArrayObject;
use CodeIgniter\Events\Events;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\InvalidArgumentException;
use Daycry\Auth\Models\ConsentRepository;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Services\AuditLogger;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class HasConsentsTest extends DatabaseTestCase
{
    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->documents('2026-01-01');
        $this->user = fake(UserModel::class);
    }

    protected function tearDown(): void
    {
        Events::removeAllListeners('consent-accepted');
        Events::removeAllListeners('consent-withdrawn');

        parent::tearDown();
    }

    private function documents(string $termsVersion, string $marketingVersion = '1'): void
    {
        $this->injectMockAttributes(['consentDocuments' => [
            'terms'     => ['version' => $termsVersion, 'required' => true, 'url' => '/terms'],
            'marketing' => ['version' => $marketingVersion, 'required' => false],
        ]]);
    }

    public function testServiceIsBound(): void
    {
        $this->assertInstanceOf(ConsentRepository::class, service('consentRepository'));
    }

    public function testNothingIsAcceptedInitially(): void
    {
        $this->assertFalse($this->user->hasAcceptedCurrent('terms'));
        $this->assertSame(['terms'], $this->user->pendingRequiredConsents());
        $this->assertSame([], $this->user->consents());
    }

    public function testAcceptRecordsTheCurrentVersionWithRequestContext(): void
    {
        $captured = new ArrayObject();
        Events::on('consent-accepted', static function (mixed ...$args) use ($captured): void {
            $captured[] = [(int) $args[0]->id, $args[1], $args[2]];
        });

        $this->user->acceptConsent('terms');

        $this->assertTrue($this->user->hasAcceptedCurrent('terms'));
        $this->assertSame([], $this->user->pendingRequiredConsents());
        $this->seeInDatabase($this->tables['user_consents'], [
            'user_id'    => $this->user->id,
            'document'   => 'terms',
            'version'    => '2026-01-01',
            'ip_address' => '0.0.0.0',
        ]);
        $this->assertSame([[(int) $this->user->id, 'terms', '2026-01-01']], $captured->getArrayCopy());
        $this->seeInDatabase($this->tables['audit_logs'], [
            'user_id'    => $this->user->id,
            'event_type' => AuditLogger::EVENT_CONSENT_ACCEPTED,
            'metadata'   => json_encode(['document' => 'terms', 'version' => '2026-01-01']),
        ]);

        $consents = $this->user->consents();
        $this->assertCount(1, $consents);
        $this->assertNull($consents[0]->withdrawn_at);
    }

    public function testAcceptingTwiceIsIdempotent(): void
    {
        $this->user->acceptConsent('terms');
        $this->user->acceptConsent('terms');

        $this->assertCount(1, $this->user->consents());
    }

    public function testLongUserAgentIsTruncated(): void
    {
        service('consentRepository')->record($this->user->id, 'marketing', '1', '203.0.113.9', str_repeat('A', 600));

        $row = $this->db->table($this->tables['user_consents'])->where('user_id', $this->user->id)->get()->getRowArray();
        $this->assertLessThanOrEqual(255, strlen((string) $row['user_agent']));
    }

    public function testVersionBumpRequiresAcceptingAgain(): void
    {
        $this->user->acceptConsent('terms');

        $this->documents('2026-06-01');

        $this->assertFalse($this->user->hasAcceptedCurrent('terms'));
        $this->assertSame(['terms'], $this->user->pendingRequiredConsents());

        $this->user->acceptConsent('terms');
        $this->assertTrue($this->user->hasAcceptedCurrent('terms'));
        $this->assertCount(2, $this->user->consents(), 'the history keeps both versions');
    }

    public function testExplicitVersionMustMatchTheConfiguredOne(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->user->acceptConsent('terms', '1999-01-01');
    }

    public function testUnknownDocumentIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->user->acceptConsent('privacy');
    }

    public function testWithdrawMarksTheConsentAndFiresAnEvent(): void
    {
        $captured = new ArrayObject();
        Events::on('consent-withdrawn', static function (mixed ...$args) use ($captured): void {
            $captured[] = $args[1];
        });

        $this->user->acceptConsent('marketing');

        $this->assertTrue($this->user->withdrawConsent('marketing'));
        $this->assertFalse($this->user->hasAcceptedCurrent('marketing'));
        $this->assertSame(['marketing'], $captured->getArrayCopy());
        $this->assertInstanceOf(Time::class, $this->user->consents()[0]->withdrawn_at, 'the legal proof row is kept');
        $this->seeInDatabase($this->tables['audit_logs'], [
            'user_id'    => $this->user->id,
            'event_type' => AuditLogger::EVENT_CONSENT_WITHDRAWN,
        ]);

        $this->assertFalse($this->user->withdrawConsent('marketing'), 'nothing left to withdraw');
        $this->assertSame(['marketing'], $captured->getArrayCopy());
    }

    public function testConsentsAreScopedToTheUser(): void
    {
        $other = fake(UserModel::class);
        $other->acceptConsent('terms');

        $this->assertFalse($this->user->hasAcceptedCurrent('terms'));
        $this->assertSame([], $this->user->consents());
    }

    public function testFeatureOffMeansNothingIsPending(): void
    {
        $this->injectMockAttributes(['consentDocuments' => []]);

        $this->assertSame([], $this->user->pendingRequiredConsents());
        $this->assertFalse($this->user->hasAcceptedCurrent('terms'));
    }
}
