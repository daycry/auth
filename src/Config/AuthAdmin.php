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

namespace Daycry\Auth\Config;

use CodeIgniter\Config\BaseConfig;
use Daycry\Auth\Interfaces\ConfigurationSecretProviderInterface;
use Daycry\Auth\Libraries\EnvironmentConfigurationSecrets;

/**
 * Deployment policy for the optional configuration console.
 */
class AuthAdmin extends BaseConfig
{
    public bool $enabled      = false;
    public string $routePath  = 'admin/auth/config';
    public bool $requireHttps = true;

    /**
     * Maximum age of a TOTP or passkey step-up in the current session.
     */
    public int $proofLifetime = 300;

    /**
     * Maximum time between a critical approval and its publication, in seconds.
     */
    public int $approvalLifetime = 900;

    /**
     * Operator UUID => explicit capabilities. Application RBAC grants do not
     * alter this deployment-owned list.
     *
     * @var array<string, list<string>>
     */
    public array $operators = [];

    /**
     * Operator UUID => organization UUIDs visible to that operator.
     *
     * @var array<string, list<string>>
     */
    public array $organizationScopes = [];

    /**
     * Values owned by deployment even when a web editor exists.
     *
     * @var list<string>
     */
    public array $lockedSettings = [];

    /**
     * Setting => operator-visible alias => deployment-managed secret reference.
     *
     * @var array<string, array<string, string>>
     */
    public array $secretReferences = [];

    /**
     * @var class-string<ConfigurationSecretProviderInterface>
     */
    public string $secretProvider = EnvironmentConfigurationSecrets::class;

    public ?string $DBGroup                 = null;
    public string $integrationRequestsTable = 'auth_config_integration_requests';

    /**
     * @var array{state: string, revisions: string, events: string}
     */
    public array $tables = [
        'state'     => 'auth_config_state',
        'revisions' => 'auth_config_revisions',
        'events'    => 'auth_config_events',
    ];
}
