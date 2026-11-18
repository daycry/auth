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

use CodeIgniter\Events\Events;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserConsent;
use Daycry\Auth\Exceptions\InvalidArgumentException;
use Daycry\Auth\Interfaces\ConsentRepositoryInterface;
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
        $this->assertInstanceOf(ConsentRepositoryInterface::class, service('consentRepository'));
    }

    public function testNothingIsAcceptedInitially(): void
    {
        $this->assertFalse($this->user->hasAcceptedCurrent('terms'));
        $this->assertSame(['terms'], $this->user->pendingRequiredConsents());
        $this->assertSame([], $this->user->consents());
    }

    public function testAcceptRecordsTheCurrentVersionWithRequestContext(): void
    {
        $captured = [];
        Events::on('consent-accepted', static function (User $user, string $document, string $version) use (&$captured): void {
            $captured[] = [(int) $user->id, $document, $version];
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
        $this->assertSame([[(int) $this->user->id, 'terms', '2026-01-01']], $captured);
        $this->seeInDatabase($this->tables['audit_logs'], [
            'user_id'    => $this->user->id,
            'event_type' => AuditLogger::EVENT_CONSENT_ACCEPTED,
            'metadata'   => json_encode(['document' => 'terms', 'version' => '2026-01-01']),
        ]);

        $consents = $this->user->consents();
        $this->assertCount(1, $consents);
        $this->assertInstanceOf(UserConsent::class, $consents[0]);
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
        service('superglobals')->setServer('HTTP_USER_AGENT', str_repeat('A', 600));
        service('request')->setHeader('User-Agent', str_repeat('A', 600));

        $this->user->acceptConsent('marketing');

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
        $captured = [];
        Events::on('consent-withdrawn', static function (User $user, string $document) use (&$captured): void {
            $captured[] = $document;
        });

        $this->user->acceptConsent('marketing');

        $this->assertTrue($this->user->withdrawConsent('marketing'));
        $this->assertFalse($this->user->hasAcceptedCurrent('marketing'));
        $this->assertSame(['marketing'], $captured);
        $this->assertNotNull($this->user->consents()[0]->withdrawn_at, 'the legal proof row is kept');
        $this->seeInDatabase($this->tables['audit_logs'], [
            'user_id'    => $this->user->id,
            'event_type' => AuditLogger::EVENT_CONSENT_WITHDRAWN,
        ]);

        $this->assertFalse($this->user->withdrawConsent('marketing'), 'nothing left to withdraw');
        $this->assertSame(['marketing'], $captured);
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
