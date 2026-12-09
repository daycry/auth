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
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\GroupModel;
use Daycry\Auth\Models\PermissionModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Services\AuditLogger;
use Tests\Support\SelfServiceTestCase;

/**
 * @internal
 */
final class ImpersonationControllerTest extends SelfServiceTestCase
{
    private User $admin;
    private User $target;

    protected function setUp(): void
    {
        parent::setUp();

        $this->configure(true);

        fake(PermissionModel::class, ['name' => 'users.impersonate']);
        fake(GroupModel::class, ['name' => 'superadmin']);

        $this->admin = $this->userWithPassword('admin@example.com');
        $this->admin->addPermission('users.impersonate');
        $this->target = $this->userWithPassword('customer@example.com');
    }

    private function configure(bool $enabled): void
    {
        $this->injectMockAttributesSecurity(['impersonation' => [
            'enabled'                   => $enabled,
            'permission'                => 'users.impersonate',
            'protectedGroups'           => ['superadmin'],
            'maxDuration'               => 3600,
            'requireRecentConfirmation' => true,
        ]]);

        $routes = service('routes');
        $routes->resetRoutes();
        auth()->routes($routes);
        $admin = '\Daycry\Auth\Controllers\Admin\UsersController::';
        $routes->group('admin', ['filter' => 'auth:session'], static function ($routes) use ($admin): void {
            $routes->get('users', $admin . 'index', ['as' => 'admin-users']);
            $routes->get('users/(:num)', $admin . 'show/$1', ['as' => 'admin-user-show']);
            $routes->post('users/(:num)/impersonate', $admin . 'impersonate/$1', ['as' => 'admin-user-impersonate']);
        });
        $c = '\Daycry\Auth\Controllers\UserSecurityController::';
        $routes->group('account/security', ['filter' => 'auth:session'], static function ($routes) use ($c): void {
            $routes->get('/', $c . 'index', ['as' => 'security']);
            $routes->post('password', $c . 'changePassword', ['as' => 'security-change-password-action']);
            $routes->post('email', $c . 'changeEmail', ['as' => 'security-change-email-action']);
            $routes->post('delete', $c . 'deleteAccount', ['as' => 'security-delete-account-action']);
            $routes->post('sessions/revoke-all', $c . 'revokeAllSessions', ['as' => 'security-revoke-all']);
            $routes->post('totp/disable', $c . 'totpDisable', ['as' => 'totp-disable']);
            $routes->get('totp/setup', $c . 'totpSetup', ['as' => 'totp-setup']);
            $routes->post('recovery-codes', $c . 'regenerateRecoveryCodes', ['as' => 'security-regenerate-recovery-codes']);
            $routes->post('export', $c . 'exportData', ['as' => 'security-export']);
            $routes->post('oauth/(:segment)/unlink', $c . 'unlinkOauth/$1', ['as' => 'security-unlink-oauth']);
        });
        Services::injectMock('routes', $routes);
    }

    private function asConfirmedAdmin(): void
    {
        $this->signedInAs($this->admin);
        $_SESSION['password_confirmed_at'] = time();
        $_SESSION['auth_step_up_user']     = (string) $this->admin->id;
        $this->withSession();
    }

    private function impersonating(): void
    {
        $this->asConfirmedAdmin();
        $session = auth('session')->getAuthenticator();
        $this->assertInstanceOf(Session::class, $session);
        $session->impersonate($this->target);
        $this->withSession();
    }

    public function testAdminStartsImpersonation(): void
    {
        $this->asConfirmedAdmin();

        $result = $this->post('admin/users/' . $this->target->id . '/impersonate');

        $result->assertRedirect();
        $this->assertSame($this->target->id, auth('session')->id());
        $this->assertTrue(auth()->isImpersonating());
        $this->seeInDatabase($this->tables['audit_logs'], [
            'event_type' => AuditLogger::EVENT_IMPERSONATION_STARTED,
            'user_id'    => $this->target->id,
            'actor_id'   => $this->admin->id,
        ]);
    }

    public function testStartWithoutFreshConfirmationAsksForIt(): void
    {
        $this->signedInAs($this->admin);

        $result = $this->post('admin/users/' . $this->target->id . '/impersonate');

        $result->assertRedirectTo(url_to('password-confirm-show'));
        $this->assertSame($this->admin->id, auth('session')->id());
        $this->assertSame(url_to('admin-user-show', $this->target->id), session()->getTempdata('passwordConfirmIntendedUrl'));
    }

    public function testRefusedTargetReturnsToTheUserPage(): void
    {
        $this->target->addGroup('superadmin');
        $this->asConfirmedAdmin();

        $result = $this->post('admin/users/' . $this->target->id . '/impersonate');

        $result->assertRedirectTo(url_to('admin-user-show', $this->target->id));
        $this->assertSame(lang('AuthCompliance.impersonationTargetProtected'), $this->flash('error'));
        $this->assertSame($this->admin->id, auth('session')->id());
    }

    public function testUnknownTargetIsHandled(): void
    {
        $this->asConfirmedAdmin();

        $this->post('admin/users/999999/impersonate')->assertRedirectTo(url_to('admin-users'));
        $this->assertFalse(auth()->isImpersonating());
    }

    public function testJsonStartReportsTheRefusalCode(): void
    {
        $this->signedInAs($this->admin);

        $result = $this->withHeaders(['Accept' => 'application/json'])->post('admin/users/' . $this->target->id . '/impersonate');

        $result->assertStatus(403);
        $this->assertSame('confirmation_required', json_decode($result->getJSON(), true)['code']);
    }

    public function testStopRouteRestoresTheAdmin(): void
    {
        $this->impersonating();

        $result = $this->post('auth/impersonate/stop');

        $result->assertRedirectTo(url_to('admin-user-show', $this->target->id));
        $this->assertSame($this->admin->id, auth('session')->id());
        $this->assertFalse(auth()->isImpersonating());
    }

    public function testStopWithoutImpersonationIsHarmless(): void
    {
        $this->signedInAs($this->admin);

        $this->post('auth/impersonate/stop')->assertRedirect();
        $this->assertSame($this->admin->id, auth('session')->id());
    }

    public function testSensitiveSelfServiceOperationsAreRefused(): void
    {
        $this->impersonating();
        $hash = $this->target->getPasswordHash();

        $posts = [
            'account/security/password'            => ['current_password' => self::PASSWORD, 'new_password' => 'Another-Pass-987', 'new_password_confirm' => 'Another-Pass-987'],
            'account/security/email'               => ['current_password' => self::PASSWORD, 'new_email' => 'attacker@example.com'],
            'account/security/delete'              => ['current_password' => self::PASSWORD],
            'account/security/sessions/revoke-all' => [],
            'account/security/totp/disable'        => ['token' => '000000'],
            'account/security/recovery-codes'      => [],
            'account/security/oauth/github/unlink' => [],
        ];

        foreach ($posts as $path => $data) {
            $result = $this->withSession()->post($path, $data);
            $result->assertRedirect();
            $this->assertSame(lang('AuthCompliance.impersonationActionRefused'), $this->flash('error'), $path);
        }

        $this->withSession()->get('account/security/totp/setup')->assertRedirect();
        $this->assertSame(lang('AuthCompliance.impersonationActionRefused'), $this->flash('error'));

        $user = model(UserModel::class)->findById($this->target->id);
        $this->assertSame($hash, $user->getPasswordHash());
        $this->seeInDatabase($this->tables['users'], ['id' => $this->target->id, 'username' => 'customer']);
        $this->assertTrue(auth()->isImpersonating());
    }

    public function testExportAndStepUpAreRefusedForJsonClients(): void
    {
        $this->impersonating();

        foreach (['account/security/export', 'auth/confirm-password', 'auth/confirm-password/options'] as $path) {
            $result = $this->withSession()->withHeaders(['Accept' => 'application/json'])->post($path, ['factor' => 'password', 'password' => self::PASSWORD]);
            $result->assertStatus(403);
            $this->assertSame('impersonation_forbidden', json_decode($result->getJSON(), true)['code'], $path);
        }

        $this->assertNull(session('password_confirmed_at'));
    }

    public function testFederationAndOrganizationChangesAreRefused(): void
    {
        setting('AuthIdentityProvider.enabled', true);
        setting('AuthOrganizations.enabled', true);
        $this->configure(true);
        $this->impersonating();
        $this->withHeaders(['Accept' => 'application/json']);

        foreach ([
            ['GET', 'oauth2/authorize'],
            ['POST', 'oauth2/authorize/consent'],
            ['POST', 'account/security/apps/example/revoke'],
            ['POST', 'organizations/example/members/customer/role'],
        ] as [$method, $path]) {
            $result = $this->withSession()->call($method, $path);
            $result->assertStatus(403);
            $this->assertSame('impersonation_forbidden', json_decode($result->getJSON(), true)['code']);
        }
    }

    public function testReadOnlyOverviewStaysAvailable(): void
    {
        $this->impersonating();

        $this->withSession()->get('account/security')->assertStatus(200);
    }

    public function testBannerHelper(): void
    {
        helper('impersonation');
        $this->assertSame('', impersonation_banner());

        $this->impersonating();

        $html = impersonation_banner();
        $this->assertStringContainsString(site_url('auth/impersonate/stop'), $html);
        $this->assertStringContainsString('customer', $html);
        $this->assertStringContainsString('admin', $html);
        $this->assertStringContainsString('name="' . csrf_token() . '"', $html);
    }

    public function testOauthLinkingIsRefused(): void
    {
        $this->impersonating();

        $this->withSession()->get('oauth/link/github')->assertRedirect();
        $this->assertSame(lang('AuthCompliance.impersonationActionRefused'), $this->flash('error'));
    }

    public function testConsentIsNeverGivenByTheAdministrator(): void
    {
        $this->injectMockAttributes(['consentDocuments' => ['terms' => ['version' => '1', 'required' => true]]]);
        $this->configure(true);
        $routes = service('routes');
        $routes->get('dashboard', static fn (): string => 'dashboard content', ['filter' => ['auth:session', 'consent']]);
        Services::injectMock('routes', $routes);

        $this->impersonating();

        // The pending consent of the user does not lock the administrator out...
        $this->withSession()->get('dashboard')->assertSee('dashboard content');

        // ...but they cannot accept it on the user's behalf.
        $result = $this->withSession()->post('account/consent', ['consent' => ['terms' => '1']]);
        $result->assertRedirect();
        $this->assertSame(lang('AuthCompliance.impersonationActionRefused'), $this->flash('error'));
        $this->assertFalse($this->target->hasAcceptedCurrent('terms'));
    }

    public function testDisabledFeatureRegistersNoStopRouteAndRefusesStart(): void
    {
        $this->configure(false);
        $this->asConfirmedAdmin();

        $this->assertFalse(route_to('impersonate-stop'));
        $result = $this->post('admin/users/' . $this->target->id . '/impersonate');
        $result->assertStatus(404);
        $this->assertSame($this->admin->id, auth('session')->id());
    }
}
