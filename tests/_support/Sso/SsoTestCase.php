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

namespace Tests\Support\Sso;

use CodeIgniter\Test\FeatureTestTrait;
use Config\Services;
use Daycry\Auth\Auth as AuthService;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Services\SsoManager;
use Tests\Support\CapturingEmail;
use Tests\Support\DatabaseTestCase;
use Tests\Support\Organizations\OrganizationFixtures;

/**
 * Base for the enterprise SSO feature tests.
 *
 * @internal
 */
abstract class SsoTestCase extends DatabaseTestCase
{
    use FeatureTestTrait;
    use OrganizationFixtures;

    protected $namespace;
    protected Organization $org;

    protected function setUp(): void
    {
        $_SESSION = [];
        parent::setUp();
        $this->enableOrganizations(['ssoEnabled' => true]);

        $routes = service('routes');
        (new AuthService(config('Auth')))->routes($routes, ['routeFilters' => false]);
        Services::injectMock('routes', $routes);

        CapturingEmail::install();
        $this->org = $this->orgRepository()->create(['name' => 'Acme', 'slug' => 'acme']);
    }

    /**
     * @param array<string, mixed> $config
     * @param array<string, mixed> $options
     */
    protected function connection(string $protocol, array $config, array $options = [], array $domains = ['acme.test']): SsoConnection
    {
        return service('ssoConnectionRepository')->create($this->org->id, $protocol, ucfirst($protocol) . ' IdP', $domains, $config, $options + ['enabled' => true]);
    }

    /**
     * The pending flow stored by the last start request.
     *
     * @return array<string, mixed>
     */
    protected function flow(): array
    {
        return (array) ($_SESSION[SsoManager::SESSION_FLOW] ?? []);
    }

    protected function loggedInUserId(): ?int
    {
        $id = $_SESSION['user']['id'] ?? null;

        return $id === null ? null : (int) $id;
    }

    /**
     * A fresh request carrying the current session.
     */
    protected function continueSession(): static
    {
        Services::resetSingle('auth');
        Services::resetSingle('ssoManager');

        return $this->withSession($_SESSION);
    }
}
