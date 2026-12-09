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

namespace Tests\Authentication;

use CodeIgniter\Events\Events;
use CodeIgniter\Test\Mock\MockSession;
use Config\Services;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\ImpersonationException;
use Daycry\Auth\Models\GroupModel;
use Daycry\Auth\Models\PermissionModel;
use Daycry\Auth\Models\RememberModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Services\AuditLogger;
use Daycry\Auth\Services\MfaPolicy;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class ImpersonationTest extends DatabaseTestCase
{
    private User $admin;
    private User $target;

    /**
     * @var list<array{0: string, 1: list<mixed>}>
     */
    private array $events = [];

    protected function setUp(): void
    {
        parent::setUp();

        $_SESSION = [];
        $this->configure();

        fake(PermissionModel::class, ['name' => 'users.impersonate']);
        fake(GroupModel::class, ['name' => 'superadmin']);

        $this->admin = fake(UserModel::class, ['username' => 'admin']);
        $this->admin->addPermission('users.impersonate');
        $this->target = fake(UserModel::class, ['username' => 'customer']);

        foreach (['impersonation-started', 'impersonation-stopped', 'login'] as $event) {
            Events::on($event, function (...$args) use ($event): void {
                $this->events[] = [$event, $args];
            });
        }
    }

    protected function tearDown(): void
    {
        foreach (['impersonation-started', 'impersonation-stopped', 'login'] as $event) {
            Events::removeAllListeners($event);
        }

        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function configure(array $overrides = []): void
    {
        $this->injectMockAttributesSecurity(['impersonation' => array_merge([
            'enabled'                   => true,
            'permission'                => 'users.impersonate',
            'protectedGroups'           => ['superadmin'],
            'maxDuration'               => 3600,
            'requireRecentConfirmation' => true,
        ], $overrides)]);
    }

    private function session(): Session
    {
        $session = auth('session')->getAuthenticator();
        $this->assertInstanceOf(Session::class, $session);

        return $session;
    }

    /**
     * @return list<array{0: string, 1: list<mixed>}>
     */
    private function recordedEvents(): array
    {
        return $this->events;
    }

    private function signInAdmin(bool $confirmed = true): void
    {
        $this->session()->login($this->admin);

        if ($confirmed) {
            $_SESSION['password_confirmed_at'] = time();
            $_SESSION['auth_step_up_user']     = (string) $this->admin->id;
        }
        $this->events = [];
    }

    /**
     * Simulates the next HTTP request: fresh authenticator, same session.
     */
    private function nextRequest(): Session
    {
        Services::resetSingle('auth');

        return $this->session();
    }

    private function assertRefused(string $expectedCode, ?User $target = null): void
    {
        try {
            $this->session()->impersonate($target ?? $this->target);
            $this->fail('Impersonation should have been refused: ' . $expectedCode);
        } catch (ImpersonationException $e) {
            $this->assertSame($expectedCode, $e->reasonCode);
        }

        $this->assertFalse($this->session()->isImpersonating());
    }

    public function testStartSwitchesToTheTargetAndRegeneratesTheSession(): void
    {
        $this->signInAdmin();
        $_SESSION['auth_mfa_user'] = (string) $this->admin->id;
        $_SESSION['auth_mfa_at']   = time();
        /** @var MockSession $store */
        $store                = session();
        $store->didRegenerate = false;

        $this->session()->impersonate($this->target);

        $this->assertTrue($store->didRegenerate);
        $this->assertTrue($this->session()->isImpersonating());
        $this->assertSame($this->target->id, $this->session()->getUser()->id);
        $this->assertSame($this->admin->id, $this->session()->getImpersonator()->id);

        // A new request sees the same thing.
        $next = $this->nextRequest();
        $this->assertSame($this->target->id, $next->getUser()->id);
        $this->assertTrue(auth()->isImpersonating());
        $this->assertSame($this->target->id, auth()->id());

        // No proof of the admin carries over to the target's account.
        $this->assertFalse(service('mfaPolicy')->verified($this->target));
        $this->assertNull(session('password_confirmed_at'));
        $this->assertNull(session(Session::AUTHENTICATED_AT_KEY));

        // Not a normal login of the target.
        $this->dontSeeInDatabase($this->tables['remember_tokens'], ['user_id' => $this->target->id]);
        $this->dontSeeInDatabase($this->tables['device_sessions'], ['user_id' => $this->target->id]);
        $this->assertSame([], array_filter($this->recordedEvents(), static fn (array $e): bool => $e[0] === 'login'));

        $this->assertSame([['impersonation-started', [$this->admin->id, $this->target->id]]], $this->recordedEvents());
        $this->seeInDatabase($this->tables['audit_logs'], [
            'user_id'    => $this->target->id,
            'actor_id'   => $this->admin->id,
            'event_type' => AuditLogger::EVENT_IMPERSONATION_STARTED,
        ]);
    }

    public function testStopRestoresTheImpersonator(): void
    {
        $this->signInAdmin();
        $_SESSION[MfaPolicy::PROOF_USER_KEY] = (string) $this->admin->id;
        $_SESSION[MfaPolicy::PROOF_AT_KEY]   = time() - 10;
        $startedAt                           = (int) session('auth_session_started_at');
        $this->session()->impersonate($this->target);
        $this->events = [];

        $session = $this->nextRequest();
        /** @var MockSession $store */
        $store                = session();
        $store->didRegenerate = false;

        $session->stopImpersonating();

        $this->assertTrue($store->didRegenerate);
        $this->assertFalse($session->isImpersonating());
        $this->assertNull($session->getImpersonator());
        $this->assertSame($this->admin->id, $session->getUser()->id);
        $this->assertSame($this->admin->id, $this->nextRequest()->getUser()->id);
        $this->assertTrue(service('mfaPolicy')->verified($this->admin), 'the admin keeps their own MFA proof');
        $this->assertNotNull(session(Session::AUTHENTICATED_AT_KEY));
        $this->assertSame($startedAt, (int) session('auth_session_started_at'), 'impersonation never extends the absolute session lifetime');
        $this->assertNull(session('password_confirmed_at'), 'a new step-up is needed to impersonate again');

        $this->assertSame([['impersonation-stopped', [$this->admin->id, $this->target->id, 'manual']]], $this->recordedEvents());
        $this->seeInDatabase($this->tables['audit_logs'], [
            'user_id'    => $this->target->id,
            'actor_id'   => $this->admin->id,
            'event_type' => AuditLogger::EVENT_IMPERSONATION_STOPPED,
        ]);
    }

    public function testStopWithoutImpersonationIsANoOp(): void
    {
        $this->signInAdmin();

        $this->session()->stopImpersonating();

        $this->assertSame($this->admin->id, $this->session()->getUser()->id);
        $this->assertSame([], $this->recordedEvents());
    }

    public function testExpiryRestoresTheImpersonator(): void
    {
        $this->configure(['maxDuration' => 60]);
        $this->signInAdmin();
        $this->session()->impersonate($this->target);
        $this->events = [];

        $_SESSION['auth_impersonation']['started_at'] = time() - 61;

        $session = $this->nextRequest();
        $this->assertSame($this->admin->id, $session->getUser()->id);
        $this->assertFalse($session->isImpersonating());
        $this->assertSame('expired', $this->recordedEvents()[0][1][2]);
    }

    public function testLogoutDuringImpersonationRestoresTheImpersonator(): void
    {
        $this->signInAdmin();
        $this->session()->impersonate($this->target);
        $this->events = [];

        $session = $this->nextRequest();
        $session->logout();

        $this->assertSame($this->admin->id, $this->nextRequest()->getUser()->id);
        $this->assertSame('logout', $this->recordedEvents()[0][1][2]);
    }

    public function testImpersonatorLosingThePermissionEndsTheWholeSession(): void
    {
        $this->signInAdmin();
        $this->session()->impersonate($this->target);

        $this->admin->removePermission('users.impersonate');
        $this->admin->clearPermissionCache();

        $session = $this->nextRequest();
        $this->assertFalse($session->loggedIn());
        $this->assertNull(session('auth_impersonation'));
        $events = $this->recordedEvents();
        $this->assertSame('revoked', $events[array_key_last($events)][1][2]);
    }

    public function testBannedImpersonatorEndsTheWholeSession(): void
    {
        $this->signInAdmin();
        $this->session()->impersonate($this->target);

        $this->admin->ban('compromised');

        $this->assertFalse($this->nextRequest()->loggedIn());
    }

    public function testRefusedWhenDisabled(): void
    {
        $this->configure(['enabled' => false]);
        $this->signInAdmin();

        $this->assertRefused(ImpersonationException::DISABLED);
    }

    public function testRefusedWhenNotSignedIn(): void
    {
        $this->assertRefused(ImpersonationException::NOT_AUTHENTICATED);
    }

    public function testRefusedForSelf(): void
    {
        $this->signInAdmin();

        $this->assertRefused(ImpersonationException::SELF, $this->admin);
    }

    public function testRefusedForBannedTarget(): void
    {
        $this->target->ban();
        $this->signInAdmin();

        $this->assertRefused(ImpersonationException::TARGET_BANNED);
    }

    public function testRefusedForProtectedGroups(): void
    {
        $this->target->addGroup('superadmin');
        $this->signInAdmin();

        $this->assertRefused(ImpersonationException::TARGET_PROTECTED);
    }

    public function testRefusedForTargetsHoldingThePermission(): void
    {
        $this->target->addPermission('users.impersonate');
        $this->signInAdmin();

        $this->assertRefused(ImpersonationException::TARGET_PROTECTED);
    }

    public function testRefusedWhenNested(): void
    {
        $other = fake(UserModel::class);
        $this->signInAdmin();
        $this->session()->impersonate($this->target);

        try {
            $this->session()->impersonate($other);
            $this->fail('Nested impersonation must be refused.');
        } catch (ImpersonationException $e) {
            $this->assertSame(ImpersonationException::NESTED, $e->reasonCode);
        }

        $this->assertSame($this->target->id, $this->session()->getUser()->id);
    }

    public function testRefusedFromARememberMeOnlySession(): void
    {
        $this->configure(['requireRecentConfirmation' => false]);
        $this->signInAdmin();
        unset($_SESSION[Session::AUTHENTICATED_AT_KEY]);

        $this->assertRefused(ImpersonationException::NOT_INTERACTIVE);
    }

    public function testRefusedWithoutThePermission(): void
    {
        $this->admin->removePermission('users.impersonate');
        $this->admin->clearPermissionCache();
        $this->signInAdmin();

        $this->assertRefused(ImpersonationException::FORBIDDEN);
    }

    public function testRefusedWithoutFreshConfirmation(): void
    {
        $this->signInAdmin(false);
        $this->assertRefused(ImpersonationException::CONFIRMATION_REQUIRED);

        // A proof bound to another account does not count.
        $_SESSION['password_confirmed_at'] = time();
        $_SESSION['auth_step_up_user']     = (string) $this->target->id;
        $this->assertRefused(ImpersonationException::CONFIRMATION_REQUIRED);

        // An expired proof does not count.
        $_SESSION['password_confirmed_at'] = time() - (int) setting('AuthSecurity.passwordConfirmationLifetime') - 1;
        $_SESSION['auth_step_up_user']     = (string) $this->admin->id;
        $this->assertRefused(ImpersonationException::CONFIRMATION_REQUIRED);
    }

    public function testConfirmationCanBeMadeOptional(): void
    {
        $this->configure(['requireRecentConfirmation' => false]);
        $this->signInAdmin(false);

        $this->session()->impersonate($this->target);

        $this->assertTrue($this->session()->isImpersonating());
    }

    public function testNoRememberMeTokenIsIssuedEvenWhenRequested(): void
    {
        $this->signInAdmin();

        $this->session()->remember()->impersonate($this->target);

        $this->assertSame(0, model(RememberModel::class)->where('user_id', $this->target->id)->countAllResults());
    }

    public function testFacadeReportsNoImpersonationNormally(): void
    {
        $this->assertFalse(auth()->isImpersonating());

        $this->signInAdmin();
        $this->assertFalse(auth()->isImpersonating());
    }
}
