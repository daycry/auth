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

namespace Daycry\Auth\Controllers\Admin;

use Closure;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Models\ConfigurationIntegrationStore;
use Daycry\Auth\Models\ConfigurationRevisionStore;
use Daycry\Auth\Services\Configuration\ConfigurationAccess;
use Daycry\Auth\Services\Configuration\ConfigurationCatalog;
use Daycry\Auth\Services\Configuration\ConfigurationIntegrations;
use Daycry\Auth\Services\Configuration\ConfigurationManager;
use Daycry\Auth\Services\Configuration\ConfigurationOidcOperations;
use Daycry\Auth\Services\Configuration\ConfigurationSecrets;
use Daycry\Auth\Services\Configuration\ConfigurationSettingsHandler;
use Daycry\Auth\Services\Configuration\ConfigurationSsoOperations;
use Throwable;

class ConfigurationController extends BaseAdminController
{
    /**
     * @var array<string, array{0: string, 1: string, 2: string}>
     */
    public const ROUTES = [
        'auth-config-index'               => ['get', '', 'index'],
        'auth-config-draft'               => ['post', 'drafts', 'draft'],
        'auth-config-review'              => ['get', 'revisions/(:segment)', 'review/$1'],
        'auth-config-approve'             => ['post', 'revisions/(:segment)/approve', 'approve/$1'],
        'auth-config-publish'             => ['post', 'revisions/(:segment)/publish', 'publish/$1'],
        'auth-config-restore'             => ['post', 'revisions/(:segment)/restore', 'restore/$1'],
        'auth-config-oidc'                => ['get', 'integrations/oidc', 'oidc'],
        'auth-config-oidc-draft'          => ['post', 'integrations/oidc', 'draftOidc'],
        'auth-config-organization'        => ['get', 'integrations/organizations/(:segment)', 'organization/$1'],
        'auth-config-scim-draft'          => ['post', 'integrations/organizations/(:segment)/scim', 'draftScim/$1'],
        'auth-config-sso-draft'           => ['post', 'integrations/organizations/(:segment)/sso', 'draftSso/$1'],
        'auth-config-integration-review'  => ['get', 'integrations/requests/(:segment)', 'reviewIntegration/$1'],
        'auth-config-integration-approve' => ['post', 'integrations/requests/(:segment)/approve', 'approveIntegration/$1'],
        'auth-config-integration-execute' => ['post', 'integrations/requests/(:segment)/execute', 'executeIntegration/$1'],
    ];

    public function index(): ResponseInterface
    {
        return $this->run('auth-config-index', ConfigurationAccess::VIEW, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access): ResponseInterface {
            $active    = $manager->active($actor);
            $settings  = [];
            $installed = ConfigurationSettingsHandler::installed();

            foreach ($catalog->definitions() as $key => $definition) {
                $value          = $catalog->readable($key) ? setting($key) : null;
                $settings[$key] = $definition + [
                    'value'  => is_bool($value) || is_int($value) ? $value : null,
                    'origin' => match (true) {
                        $definition['mode'] === 'locked'             => 'Deployment',
                        $installed && isset($active['values'][$key]) => 'Active revision',
                        $catalog->readable($key)                     => 'Application configuration',
                        default                                      => 'Deployment or provider',
                    },
                ];
            }

            return $this->page('index', [
                'active'             => $active,
                'settings'           => $settings,
                'history'            => $manager->history($actor),
                'mayEdit'            => $access->allows($actor, ConfigurationAccess::EDIT) && $installed,
                'mayReadOidc'        => $access->allows($actor, ConfigurationAccess::OIDC_VIEW),
                'organizationScopes' => $access->organizationScopes($actor),
            ]);
        });
    }

    public function draft(): ResponseInterface
    {
        return $this->run('auth-config-draft', ConfigurationAccess::EDIT, function (ConfigurationManager $manager, string $actor): ResponseInterface {
            $base    = filter_var($this->request->getPost('base'), FILTER_VALIDATE_INT);
            $changes = $this->request->getPost('values') ?? [];
            $inherit = $this->request->getPost('inherit') ?? [];
            if ($base === false || $base < 0 || ! is_array($changes) || ! is_array($inherit) || ! array_is_list($inherit)) {
                throw new ConfigurationException('Invalid configuration draft.', 422);
            }

            foreach (array_keys($changes) as $key) {
                if (! is_string($key)) {
                    throw new ConfigurationException('Invalid configuration setting.', 422);
                }
            }

            return redirect()->route('auth-config-review', [$manager->draft($actor, $base, $changes, $inherit)]);
        });
    }

    public function review(string $id): ResponseInterface
    {
        return $this->run('auth-config-review', ConfigurationAccess::VIEW, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access) use ($id): ResponseInterface {
            $revision = $manager->review($id, $actor);
            $active   = $manager->active($actor);
            $critical = $manager->requiresApproval($active['values'], $revision['values']);
            $diff     = [];
            $aliases  = (new ConfigurationSecrets(config(AuthAdmin::class)))->aliases(ConfigurationSecrets::LDAP_BIND_PASSWORD);

            foreach (array_keys($active['values'] + $revision['values']) as $key) {
                if (! $catalog->readable($key) && $key !== ConfigurationSecrets::LDAP_BIND_PASSWORD) {
                    continue;
                }
                $before = $active['values'][$key] ?? null;
                $after  = $revision['values'][$key] ?? null;
                if ($before !== $after) {
                    $diff[$key] = $key === ConfigurationSecrets::LDAP_BIND_PASSWORD
                        ? array_map(static fn ($value) => $value === null || in_array($value, $aliases, true) ? $value : 'Protected reference', [$before, $after])
                        : [$before, $after];
                }
            }

            $pending  = $revision['generation'] === null && $revision['base'] === $active['generation'];
            $approved = $access->hasCurrentApproval($revision['approver'], $revision['approvedAt']);
            $tokens   = [];
            if ($pending && ConfigurationSettingsHandler::installed()) {
                if ($revision['author'] === $actor && $access->allows($actor, ConfigurationAccess::PUBLISH)
                    && (! $critical || $approved)) {
                    $tokens['publish'] = $this->confirmation('publish', $revision, $actor);
                }
                if ($critical && $revision['author'] !== $actor && $revision['approver'] === null
                    && $access->allows($actor, ConfigurationAccess::APPROVE)) {
                    $tokens['approve'] = $this->confirmation('approve', $revision, $actor);
                }
            }

            return $this->page('review', [
                'id'               => $id,
                'diff'             => $diff,
                'critical'         => $critical,
                'needsNewApproval' => $pending && $critical && $revision['approver'] !== null && ! $approved,
                'isPending'        => $pending,
                'mayRestore'       => $revision['generation'] !== null && $access->allows($actor, ConfigurationAccess::EDIT),
                'tokens'           => $tokens,
            ]);
        });
    }

    public function approve(string $id): ResponseInterface
    {
        return $this->run('auth-config-approve', ConfigurationAccess::APPROVE, function (ConfigurationManager $manager, string $actor) use ($id): ResponseInterface {
            $this->consumeConfirmation('approve', $manager->review($id, $actor), $actor);
            $manager->approve($id, $actor);

            return redirect()->route('auth-config-review', [$id]);
        });
    }

    public function publish(string $id): ResponseInterface
    {
        return $this->run('auth-config-publish', ConfigurationAccess::PUBLISH, function (ConfigurationManager $manager, string $actor) use ($id): ResponseInterface {
            $this->consumeConfirmation('publish', $manager->review($id, $actor), $actor);
            $manager->publish($id, $actor);

            return redirect()->route('auth-config-index');
        });
    }

    public function restore(string $id): ResponseInterface
    {
        return $this->run('auth-config-restore', ConfigurationAccess::EDIT, static fn (ConfigurationManager $manager, string $actor): ResponseInterface => redirect()->route('auth-config-review', [$manager->draftRestore($id, $actor)]));
    }

    public function oidc(): ResponseInterface
    {
        return $this->run('auth-config-oidc', ConfigurationAccess::OIDC_VIEW, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access): ResponseInterface {
            $clients = service('oidcClientRepository')->all();
            $rows    = array_map(static fn (OidcClient $client): array => [
                $client->client_id, $client->name, $client->token_endpoint_auth_method, $client->isRevoked() ? 'Revoked' : 'Active',
            ], $clients);

            return $this->page('resources', [
                'title'                => 'OpenID Connect clients',
                'tables'               => [['Clients', ['Client ID', 'Name', 'Authentication', 'Status'], $rows]],
                'mayReadConfiguration' => $access->allows($actor, ConfigurationAccess::VIEW),
                'scim'                 => null,
                'sso'                  => null,
                'oidc'                 => [
                    'mayManage' => $access->allows($actor, ConfigurationAccess::OIDC_MANAGE),
                    'targets'   => array_values(array_filter($clients, static fn (OidcClient $client): bool => ! $client->isRevoked())),
                    'requests'  => $this->integrations($access)->recent($actor, ConfigurationOidcOperations::FAMILY, ''),
                ],
            ]);
        });
    }

    public function organization(string $uuid): ResponseInterface
    {
        return $this->run('auth-config-organization', ConfigurationAccess::ORGANIZATION_VIEW, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access) use ($uuid): ResponseInterface {
            $integrations = $this->integrations($access);
            $organization = $integrations->organization($actor, $uuid);

            $ssoConnections = service('ssoConnectionRepository')->forOrganization($organization->id);
            $connections    = array_map(static fn (SsoConnection $connection): array => [
                $connection->uuid, $connection->name, $connection->protocol, $connection->enabled ? 'Enabled' : 'Disabled',
            ], $ssoConnections);
            $scimTokens = service('scimTokenRepository')->forOrganization($organization->id);
            $tokens     = array_map(static fn (ScimToken $token): array => [
                $token->uuid, $token->name ?? '', $token->revoked_at === null ? 'Not revoked' : 'Revoked',
            ], $scimTokens);

            return $this->page('resources', [
                'title' => $organization->name,
                'oidc'  => null,
                'sso'   => [
                    'organization' => $uuid,
                    'mayManage'    => $access->allows($actor, ConfigurationAccess::SSO_MANAGE),
                    'targets'      => $ssoConnections,
                    'requests'     => $integrations->recent($actor, ConfigurationSsoOperations::FAMILY, $uuid),
                ],
                'mayReadConfiguration' => $access->allows($actor, ConfigurationAccess::VIEW),
                'scim'                 => [
                    'organization' => $uuid,
                    'mayManage'    => $access->allows($actor, ConfigurationAccess::SCIM_MANAGE),
                    'targets'      => array_values(array_filter($scimTokens, static fn (ScimToken $token): bool => $token->revoked_at === null)),
                    'requests'     => $integrations->recent($actor, ConfigurationIntegrations::SCIM, $uuid),
                ],
                'tables' => [
                    ['SSO connections', ['ID', 'Name', 'Protocol', 'Status'], $connections],
                    ['SCIM tokens', ['ID', 'Name', 'Revocation'], $tokens],
                ],
            ]);
        });
    }

    public function draftScim(string $uuid): ResponseInterface
    {
        return $this->run('auth-config-scim-draft', ConfigurationAccess::SCIM_MANAGE, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access) use ($uuid): ResponseInterface {
            $input = $this->request->getPost(['operation', 'target', 'name', 'days']);
            $id    = $this->integrations($access)->draftScim($actor, $uuid, $input);

            return redirect()->route('auth-config-integration-review', [$id]);
        });
    }

    public function draftSso(string $uuid): ResponseInterface
    {
        return $this->run('auth-config-sso-draft', ConfigurationAccess::SSO_MANAGE, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access) use ($uuid): ResponseInterface {
            $input = $this->request->getPost(['operation', 'target', 'name']);
            $id    = $this->integrations($access)->draftSso($actor, $uuid, $input);

            return redirect()->route('auth-config-integration-review', [$id]);
        });
    }

    public function draftOidc(): ResponseInterface
    {
        return $this->run('auth-config-oidc-draft', ConfigurationAccess::OIDC_MANAGE, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access): ResponseInterface {
            $input = $this->request->getPost(['operation', 'target', 'name', 'redirectUris', 'postLogoutRedirectUris', 'scopes', 'authMethod']);
            $id    = $this->integrations($access)->draftOidc($actor, $input);

            return redirect()->route('auth-config-integration-review', [$id]);
        });
    }

    public function reviewIntegration(string $id): ResponseInterface
    {
        return $this->run('auth-config-integration-review', null, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access) use ($id): ResponseInterface {
            $integrations = $this->integrations($access);
            $request      = $integrations->review($id, $actor);
            $tokens       = [];
            if ($integrations->mayApprove($request, $actor)) {
                $tokens['approve'] = $this->confirmation('integration-approve', $request, $actor);
            }
            if ($integrations->mayExecute($request, $actor)) {
                $tokens['execute'] = $this->confirmation('integration-execute', $request, $actor);
            }

            return $this->page('integration-review', ['change' => $request, 'tokens' => $tokens]);
        });
    }

    public function approveIntegration(string $id): ResponseInterface
    {
        return $this->run('auth-config-integration-approve', ConfigurationAccess::INTEGRATION_APPROVE, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access) use ($id): ResponseInterface {
            $integrations = $this->integrations($access);
            $this->consumeConfirmation('integration-approve', $integrations->review($id, $actor), $actor);
            $integrations->approve($id, $actor);

            return redirect()->route('auth-config-integration-review', [$id]);
        });
    }

    public function executeIntegration(string $id): ResponseInterface
    {
        return $this->run('auth-config-integration-execute', null, function (ConfigurationManager $manager, string $actor, ConfigurationCatalog $catalog, ConfigurationAccess $access) use ($id): ResponseInterface {
            $integrations = $this->integrations($access);
            $request      = $integrations->review($id, $actor);
            $this->consumeConfirmation('integration-execute', $request, $actor);
            $result = $integrations->execute($id, $actor);

            return $this->page('integration-result', ['requestId' => $id, 'result' => $result]);
        });
    }

    private function integrations(ConfigurationAccess $access): ConfigurationIntegrations
    {
        return new ConfigurationIntegrations($access, ConfigurationIntegrationStore::connect(config(AuthAdmin::class)));
    }

    /**
     * @param Closure(ConfigurationManager, string, ConfigurationCatalog, ConfigurationAccess): ResponseInterface $action
     */
    private function run(string $route, ?string $capability, Closure $action): ResponseInterface
    {
        try {
            $policy = config(AuthAdmin::class);
            if (! $policy->enabled || ($this->routerOptions()['as'] ?? null) !== $route
                                   || ! $this->request instanceof IncomingRequest || ! $this->request->is(self::ROUTES[$route][0])) {
                throw new ConfigurationException('Configuration console not found.', 404);
            }
            if (($policy->requireHttps || ENVIRONMENT === 'production') && ! $this->request->isSecure()) {
                throw new ConfigurationException('The configuration console requires HTTPS.', 403);
            }

            $access = new ConfigurationAccess($policy);
            $actor  = $access->currentOperator($capability);
            if ($this->request->is('post') && ! service('throttler')->check('auth-config-' . hash('sha256', $actor), 20, 60)) {
                throw new ConfigurationException('Too many configuration requests. Try again shortly.', 429);
            }
            $catalog = new ConfigurationCatalog($policy);
            $manager = new ConfigurationManager($catalog, $access, ConfigurationRevisionStore::connect($policy));

            return $this->secureResponse($action($manager, $actor, $catalog, $access));
        } catch (ConfigurationException $e) {
            log_message('notice', 'Configuration administration request refused ({route}, {status}).', ['route' => $route, 'status' => $e->getCode()]);

            return $this->page('error', ['message' => $e->getMessage()], $e->getCode());
        } catch (Throwable $e) {
            log_message('error', 'Configuration administration request failed ({type}).', ['type' => $e::class]);

            return $this->page('error', ['message' => 'Configuration administration is temporarily unavailable.'], 503);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function routerOptions(): array
    {
        return service('router')->getMatchedRouteOptions() ?? [];
    }

    /**
     * @param array<string, mixed> $revision
     */
    private function confirmation(string $operation, array $revision, string $actor): string
    {
        $token = bin2hex(random_bytes(32));
        session()->setTempdata('auth_configuration_' . $operation, [
            'token'  => hash('sha256', $token),
            'digest' => $this->digest($revision, $actor),
        ], 120);

        return $token;
    }

    /**
     * @param array<string, mixed> $revision
     */
    private function consumeConfirmation(string $operation, array $revision, string $actor): void
    {
        $key   = 'auth_configuration_' . $operation;
        $proof = session()->getTempdata($key);
        session()->removeTempdata($key);
        $token = $this->request->getPost('confirmation');

        if (! is_array($proof) || ! is_string($token) || strlen($token) !== 64
                               || ! hash_equals($proof['token'], hash('sha256', $token))
                               || ! hash_equals($proof['digest'], $this->digest($revision, $actor))) {
            throw new ConfigurationException('Review the revision again to confirm this operation.', 409);
        }
    }

    /**
     * @param array<string, mixed> $revision
     */
    private function digest(array $revision, string $actor): string
    {
        return hash('sha256', json_encode([session_id(), $actor, $revision], JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<string, mixed> $data
     */
    private function page(string $screen, array $data, int $status = 200): ResponseInterface
    {
        $body = view('Daycry\\Auth\\Views\\admin\\configuration', $data + ['screen' => $screen], ['saveData' => false]);

        return $this->secureResponse($this->response->setStatusCode($status)->setBody($body));
    }

    private function secureResponse(ResponseInterface $response): ResponseInterface
    {
        return $response
            ->setHeader('Cache-Control', 'no-store')
            ->setHeader('X-Frame-Options', 'DENY')
            ->setHeader('Referrer-Policy', 'no-referrer')
            ->setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
    }
}
