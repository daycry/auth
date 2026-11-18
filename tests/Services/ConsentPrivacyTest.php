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

use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Services\UserAnonymizer;
use Daycry\Auth\Services\UserDataExporter;
use Tests\Support\DatabaseTestCase;

/**
 * Consent history in GDPR export and anonymisation.
 *
 * @internal
 */
final class ConsentPrivacyTest extends DatabaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->injectMockAttributes(['consentDocuments' => [
            'terms'     => ['version' => '2026-01-01', 'required' => true],
            'marketing' => ['version' => '1', 'required' => false],
        ]]);
    }

    public function testExportIncludesTheConsentHistory(): void
    {
        $user = fake(UserModel::class);
        $user->acceptConsent('terms');
        $user->acceptConsent('marketing');
        $user->withdrawConsent('marketing');

        $export = (new UserDataExporter())->export($user);

        $this->assertArrayHasKey('consents', $export);
        $this->assertCount(2, $export['consents']);
        $byDocument = array_column($export['consents'], null, 'document');
        $this->assertSame('2026-01-01', $byDocument['terms']['version']);
        $this->assertNull($byDocument['terms']['withdrawn_at']);
        $this->assertNotNull($byDocument['marketing']['withdrawn_at']);
        $this->assertSame('0.0.0.0', $byDocument['terms']['ip_address']);
        $this->assertArrayHasKey('accepted_at', $byDocument['terms']);
    }

    public function testExportWithoutConsentsHasAnEmptyHistory(): void
    {
        $this->assertSame([], (new UserDataExporter())->export(fake(UserModel::class))['consents']);
    }

    public function testAnonymizeKeepsTheProofButDropsNetworkData(): void
    {
        $user  = fake(UserModel::class);
        $other = fake(UserModel::class);
        $user->acceptConsent('terms');
        $other->acceptConsent('terms');

        (new UserAnonymizer())->anonymize($user, 'cli');

        $this->seeInDatabase($this->tables['user_consents'], [
            'user_id'    => $user->id,
            'document'   => 'terms',
            'version'    => '2026-01-01',
            'ip_address' => null,
            'user_agent' => null,
        ]);
        $this->seeInDatabase($this->tables['user_consents'], ['user_id' => $other->id, 'ip_address' => '0.0.0.0']);
    }
}
