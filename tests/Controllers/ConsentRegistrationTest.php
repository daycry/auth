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

use ArrayObject;
use CodeIgniter\Events\Events;
use CodeIgniter\Test\FeatureTestTrait;
use Config\Services;
use Daycry\Auth\Auth as AuthService;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserConsent;
use Daycry\Auth\Exceptions\ValidationException;
use Daycry\Auth\Interfaces\ConsentRepositoryInterface;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Support\ComposableUserProvider;
use Tests\Support\DatabaseTestCase;
use Tests\Support\ProvisionedUser;

/**
 * @internal
 */
final class ConsentRegistrationTest extends DatabaseTestCase
{
    use FeatureTestTrait;

    private const PASSWORD = 'Correct-Horse-Battery-9';

    protected function tearDown(): void
    {
        Events::removeAllListeners('consent-accepted');

        parent::tearDown();
    }

    private function boot(bool $withDocuments = true): void
    {
        $this->injectMockAttributes(['consentDocuments' => $withDocuments ? [
            'terms'     => ['version' => '2026-01-01', 'required' => true, 'url' => '/terms', 'label' => 'Terms of Service'],
            'privacy'   => ['version' => '3', 'required' => true],
            'marketing' => ['version' => '1', 'required' => false],
        ] : []]);

        $routes = service('routes');
        $routes->resetRoutes();
        (new AuthService(config('Auth')))->routes($routes);
        Services::injectMock('routes', $routes);
    }

    /**
     * @param array<string, mixed> $consent
     *
     * @return array<string, mixed>
     */
    private function form(array $consent = []): array
    {
        $form = [
            'email'            => 'alice@example.com',
            'username'         => 'alice',
            'password'         => self::PASSWORD,
            'password_confirm' => self::PASSWORD,
        ];

        return $consent === [] ? $form : $form + ['consent' => $consent];
    }

    public function testRegistrationWithoutRequiredConsentFails(): void
    {
        $this->boot();

        $result = $this->post('register', $this->form(['terms' => '1']));

        $result->assertRedirectTo(config('Auth')->registerRoute());
        $errors = session('errors');
        $this->assertArrayHasKey('consent.privacy', $errors);
        $this->assertArrayNotHasKey('consent.terms', $errors);
        $this->dontSeeInDatabase($this->tables['identities'], ['secret' => 'alice@example.com']);
        $this->dontSeeInDatabase($this->tables['users'], ['username' => 'alice']);
    }

    public function testValidationAndConsentErrorsAreReportedTogether(): void
    {
        $this->boot();

        $result = $this->post('register', ['email' => 'not-an-email']);

        $result->assertRedirect();
        $errors = session('errors');
        $this->assertArrayHasKey('email', $errors);
        $this->assertArrayHasKey('consent.terms', $errors);
        $this->assertStringContainsString('Terms of Service', (string) $errors['consent.terms']);
    }

    public function testJsonRegistrationWithoutRequiredConsentIs422(): void
    {
        $this->boot();

        $result = $this->withBodyFormat('json')->post('register', $this->form(['terms' => true, 'privacy' => false]));

        $result->assertStatus(422);
        $json = json_decode($result->getJSON(), true);
        $this->assertSame('error', $json['status']);
        $this->assertArrayHasKey('consent.privacy', $json['errors']);
        $this->dontSeeInDatabase($this->tables['users'], ['username' => 'alice']);
    }

    #[TestWith([false])]
    #[TestWith([true])]
    public function testRegistrationRecordsRequiredAndTickedOptionalConsents(bool $customProvider): void
    {
        $this->boot();
        if ($customProvider) {
            $this->injectMockAttributes(['userProvider' => ComposableUserProvider::class]);
        }
        $events = new ArrayObject();
        Events::on('consent-accepted', static function (mixed ...$args) use ($events): void {
            $events[] = $args[1] . '@' . $args[2];
        });

        $result = $this->post('register', $this->form(['terms' => '1', 'privacy' => 'on', 'marketing' => '1']));

        $result->assertRedirect();
        if ($customProvider) {
            $this->assertInstanceOf(ProvisionedUser::class, auth('session')->user());
        }

        $user = auth()->getProvider()->findByCredentials(['email' => 'alice@example.com']);
        $this->assertInstanceOf(User::class, $user);
        $this->assertTrue($user->active);
        $this->seeInDatabase($this->tables['user_consents'], ['user_id' => $user->id, 'document' => 'terms', 'version' => '2026-01-01', 'ip_address' => '0.0.0.0']);
        $this->seeInDatabase($this->tables['user_consents'], ['user_id' => $user->id, 'document' => 'privacy', 'version' => '3']);
        $this->seeInDatabase($this->tables['user_consents'], ['user_id' => $user->id, 'document' => 'marketing', 'version' => '1']);
        $this->assertSame(['terms@2026-01-01', 'privacy@3', 'marketing@1'], $events->getArrayCopy());
        $this->assertSame([], $user->pendingRequiredConsents());
    }

    public function testConsentWriteFailureRollsBackRegistration(): void
    {
        $this->boot();
        $this->injectMockAttributes(['userProvider' => ComposableUserProvider::class]);
        $events = new ArrayObject();
        Events::on('consent-accepted', static function () use ($events): void {
            $events[] = 'accepted';
        });

        $store      = service('consentRepository');
        $repository = $this->createMock(ConsentRepositoryInterface::class);
        $repository->expects($this->exactly(2))->method('record')->willReturnCallback(
            static function (int|string $userId, string $document, string $version, ?string $ip, ?string $agent) use ($store): UserConsent {
                if ($document === 'privacy') {
                    throw ValidationException::forFields(['consent.privacy' => 'Write rejected.']);
                }

                return $store->record($userId, $document, $version, $ip, $agent);
            },
        );
        Services::injectMock('consentRepository', $repository);

        $result = $this->withBodyFormat('json')->post('register', $this->form(['terms' => true, 'privacy' => true]));

        $result->assertStatus(422);
        $this->assertSame(['consent.privacy' => 'Write rejected.'], json_decode($result->getJSON(), true)['errors']);
        $this->dontSeeInDatabase($this->tables['users'], ['username' => 'alice']);
        $this->dontSeeInDatabase($this->tables['identities'], ['secret' => 'alice@example.com']);
        $this->seeNumRecords(0, $this->tables['groups_users'], []);
        $this->seeNumRecords(0, $this->tables['user_consents'], []);
        $this->assertSame([], $events->getArrayCopy());
        $this->assertFalse(auth()->loggedIn());
    }

    public function testUntickedOptionalConsentIsNotRecorded(): void
    {
        $this->boot();

        $this->withBodyFormat('json')->post('register', $this->form(['terms' => true, 'privacy' => true, 'marketing' => false]))->assertStatus(201);

        $user = model(config('Auth')->userProvider)->findByCredentials(['email' => 'alice@example.com']);
        $this->dontSeeInDatabase($this->tables['user_consents'], ['user_id' => $user->id, 'document' => 'marketing']);
        $this->seeNumRecords(2, $this->tables['user_consents'], ['user_id' => $user->id]);
    }

    public function testUnknownDocumentsInTheSubmissionAreIgnored(): void
    {
        $this->boot();

        $this->withBodyFormat('json')->post('register', $this->form(['terms' => true, 'privacy' => true, 'evil' => true]))->assertStatus(201);

        $this->dontSeeInDatabase($this->tables['user_consents'], ['document' => 'evil']);
    }

    public function testRegisterFormShowsTheDocuments(): void
    {
        $this->boot();

        $result = $this->get('register');

        $result->assertSee('name="consent[terms]"');
        $result->assertSee('name="consent[marketing]"');
        $result->assertSee('Terms of Service');
        $result->assertSee('href="/terms"');
    }

    public function testFeatureOffKeepsRegistrationUnchanged(): void
    {
        $this->boot(false);

        $this->assertFalse(route_to('consent'));
        $this->get('register')->assertDontSee('consent[');

        $result = $this->withBodyFormat('json')->post('register', $this->form());

        $result->assertStatus(201);
        $this->seeNumRecords(0, $this->tables['user_consents'], []);
    }
}
