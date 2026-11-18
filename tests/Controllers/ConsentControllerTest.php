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

namespace Tests\Controllers;

use Config\Services;
use Daycry\Auth\Entities\User;
use Tests\Support\SelfServiceTestCase;

/**
 * @internal
 */
final class ConsentControllerTest extends SelfServiceTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->documents('2026-01-01');
    }

    private function documents(string $termsVersion): void
    {
        $this->injectMockAttributes(['consentDocuments' => [
            'terms'     => ['version' => $termsVersion, 'required' => true, 'url' => '/terms'],
            'marketing' => ['version' => '1', 'required' => false],
        ]]);

        $routes = service('routes');
        auth()->routes($routes);
        $routes->get('dashboard', static fn (): string => 'dashboard content', ['filter' => ['auth:session', 'consent']]);
        Services::injectMock('routes', $routes);
    }

    private function freshUser(): User
    {
        return $this->userWithPassword('consent' . bin2hex(random_bytes(3)) . '@example.com');
    }

    public function testUserWithAllRequiredConsentsPassesTheFilter(): void
    {
        $user = $this->freshUser();
        $user->acceptConsent('terms');

        $this->signedInAs($user)->get('dashboard')->assertSee('dashboard content');
    }

    public function testMissingConsentRedirectsToTheReacceptancePage(): void
    {
        $user = $this->freshUser();

        $result = $this->signedInAs($user)->get('dashboard');

        $result->assertRedirectTo(url_to('consent'));
        $this->assertSame(lang('AuthCompliance.consentPending'), $this->flash('error'));
    }

    public function testJsonClientsGet403WithThePendingDocuments(): void
    {
        $user = $this->freshUser();

        $result = $this->signedInAs($user)->withHeaders(['Accept' => 'application/json'])->get('dashboard');

        $result->assertStatus(403);
        $json = json_decode($result->getJSON(), true);
        $this->assertSame('consent_required', $json['code']);
        $this->assertSame(['terms'], $json['pending']);
        $this->assertSame(url_to('consent'), $json['redirect']);
    }

    public function testVersionBumpForcesReacceptance(): void
    {
        $user = $this->freshUser();
        $user->acceptConsent('terms');

        $this->documents('2026-06-01');

        $this->signedInAs($user)->get('dashboard')->assertRedirectTo(url_to('consent'));
    }

    public function testConsentPageListsDocumentsAndAcceptanceUnblocksTheUser(): void
    {
        $user = $this->freshUser();
        $this->signedInAs($user);

        $this->get('dashboard');
        $page = $this->withSession()->get('account/consent');
        $page->assertStatus(200);
        $page->assertSee('name="consent[terms]"');
        $page->assertSee('name="consent[marketing]"');

        $result = $this->withSession()->post('account/consent', ['consent' => ['terms' => '1']]);

        $result->assertRedirectTo(site_url('dashboard'));
        $this->assertTrue($user->hasAcceptedCurrent('terms'));
        $this->assertFalse($user->hasAcceptedCurrent('marketing'));
        $this->withSession()->get('dashboard')->assertSee('dashboard content');
    }

    public function testSubmittingWithoutTheRequiredDocumentKeepsTheUserBlocked(): void
    {
        $user = $this->freshUser();

        $result = $this->signedInAs($user)->post('account/consent', ['consent' => ['marketing' => '1']]);

        $result->assertRedirectTo(url_to('consent'));
        $this->assertSame(lang('AuthCompliance.consentStillPending'), $this->flash('error'));
        $this->assertFalse($user->hasAcceptedCurrent('terms'));
        $this->assertTrue($user->hasAcceptedCurrent('marketing'));
    }

    public function testOptionalConsentCanBeWithdrawnButRequiredCannot(): void
    {
        $user = $this->freshUser();
        $user->acceptConsent('terms');
        $user->acceptConsent('marketing');

        // Neither box ticked: the optional consent is withdrawn, the required one stays.
        $result = $this->signedInAs($user)->post('account/consent', ['consent' => []]);

        $result->assertRedirect();
        $this->assertTrue($user->hasAcceptedCurrent('terms'));
        $this->assertFalse($user->hasAcceptedCurrent('marketing'));
    }

    public function testJsonConsentEndpoints(): void
    {
        $user = $this->freshUser();
        $this->signedInAs($user);

        $show = $this->withHeaders(['Accept' => 'application/json'])->get('account/consent');
        $show->assertStatus(200);
        $json = json_decode($show->getJSON(), true);
        $this->assertSame(['terms'], $json['pending']);
        $this->assertSame('2026-01-01', $json['documents']['terms']['version']);
        $this->assertFalse($json['documents']['terms']['accepted']);

        $update = $this->withSession()->withBodyFormat('json')->post('account/consent', ['consent' => ['terms' => true, 'marketing' => true]]);
        $update->assertStatus(200);
        $json = json_decode($update->getJSON(), true);
        $this->assertSame('success', $json['status']);
        $this->assertSame([], $json['pending']);
        $this->assertTrue($user->hasAcceptedCurrent('marketing'));
    }

    public function testAnonymousRequestsAreLeftToTheAuthFilter(): void
    {
        $_SESSION = [];

        $this->get('account/consent')->assertRedirect();
        $this->dontSeeInDatabase($this->tables['user_consents'], []);
    }

    public function testDisabledFeatureHasNoRoutesAndThe404sController(): void
    {
        $this->injectMockAttributes(['consentDocuments' => []]);
        $routes = service('routes');
        $routes->resetRoutes();
        auth()->routes($routes);
        $routes->get('account/consent', '\Daycry\Auth\Controllers\ConsentController::show');
        $routes->get('dashboard', static fn (): string => 'dashboard content', ['filter' => ['auth:session', 'consent']]);
        Services::injectMock('routes', $routes);

        $this->assertFalse(route_to('consent'));

        $user = $this->freshUser();
        $this->signedInAs($user)->get('dashboard')->assertSee('dashboard content');
        $this->withSession()->get('account/consent')->assertStatus(404);
    }
}
