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

namespace Tests\Controllers\Admin;

use CodeIgniter\Config\Factories;
use CodeIgniter\Exceptions\PageNotFoundException;
use CodeIgniter\Security\Exceptions\SecurityException;
use CodeIgniter\Settings\Config\Settings as SettingsConfig;
use CodeIgniter\Settings\Settings;
use CodeIgniter\Test\FeatureTestTrait;
use CodeIgniter\Test\TestResponse;
use Config\Services;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Commands\ConfigurationCommand;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Interfaces\ConfigurationSecretProviderInterface;
use Daycry\Auth\Models\ConfigurationIntegrationStore;
use Daycry\Auth\Models\ConfigurationRevisionStore;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Services\Configuration\ConfigurationAccess;
use Daycry\Auth\Services\Configuration\ConfigurationCatalog;
use Daycry\Auth\Services\Configuration\ConfigurationIntegrations;
use Daycry\Auth\Services\Configuration\ConfigurationManager;
use Daycry\Auth\Services\Configuration\ConfigurationSettingsHandler;
use Daycry\Auth\Services\MfaPolicy;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class ConfigurationControllerTest extends DatabaseTestCase
{
    use FeatureTestTrait;

    private const AUTHOR   = '00000000-0000-4000-8000-000000000001';
    private const APPROVER = '00000000-0000-4000-8000-000000000002';

    private AuthAdmin $policy;
    private ConfigurationRevisionStore $store;
    private ConfigurationManager $manager;

    protected function setUp(): void
    {
        parent::setUp();

        $this->policy               = config(AuthAdmin::class);
        $this->policy->enabled      = true;
        $this->policy->requireHttps = false;
        $this->policy->operators    = [
            self::AUTHOR   => [ConfigurationAccess::VIEW, ConfigurationAccess::EDIT, ConfigurationAccess::PUBLISH],
            self::APPROVER => [ConfigurationAccess::VIEW, ConfigurationAccess::APPROVE],
        ];
        $this->store   = ConfigurationRevisionStore::connect($this->policy);
        $this->manager = new ConfigurationManager(new ConfigurationCatalog($this->policy), new ConfigurationAccess($this->policy), $this->store);

        $settings = new class () extends SettingsConfig {
            public $handlers                = [ConfigurationSettingsHandler::ALIAS, 'array'];
            public array $authConfiguration = ['class' => ConfigurationSettingsHandler::class, 'writeable' => false];
        };
        // @phpstan-ignore staticMethod.internal (CodeIgniter config fixture registration.)
        Factories::injectMock('config', 'Settings', $settings);
        Services::injectMock('settings', new Settings($settings));
    }

    public function testDisabledConsoleRegistersNoRoute(): void
    {
        $this->policy->enabled = false;
        $this->routes();

        $this->expectException(PageNotFoundException::class);
        $this->get('admin/auth/config');
    }

    public function testReadRequiresInteractiveStrongMfaAndAnAdmittedOperator(): void
    {
        $this->routes();
        $operator = fake(UserModel::class);
        $uuid     = (string) $operator->uuid;

        $this->get('admin/auth/config')->assertStatus(401);
        $this->visit($this->proof($operator))->assertStatus(403);
        $this->policy->operators[$uuid] = [ConfigurationAccess::VIEW];

        $passwordOnly                        = $this->proof($operator);
        $passwordOnly['auth_step_up_factor'] = 'password';
        $this->visit($passwordOnly)->assertStatus(403);

        $remembered = $this->proof($operator);
        unset($remembered[Session::AUTHENTICATED_AT_KEY]);
        $this->visit($remembered)->assertStatus(403);

        $result = $this->visit($this->proof($operator));
        $result->assertStatus(200);
        $result->assertSee('AuthSecurity.recordActiveDate');
        $result->assertSee('AuthLdap.bindPassword');
        $result->assertSee('Protected');

        unset($this->policy->operators[$uuid]);
        $this->visit($this->proof($operator))->assertStatus(403);
    }

    public function testMutationRequiresCsrfEvenForAnAdmittedOperator(): void
    {
        $this->routes();
        $operator                                          = fake(UserModel::class);
        $this->policy->operators[(string) $operator->uuid] = [ConfigurationAccess::VIEW, ConfigurationAccess::EDIT];

        $this->expectException(SecurityException::class);

        try {
            $this->withSession($this->proof($operator))->post('admin/auth/config/drafts', [
                'base'   => '0',
                'values' => ['AuthSecurity.recordActiveDate' => '0'],
            ]);
        } finally {
            $this->assertSame([], $this->store->history());
        }
    }

    public function testPublishingIsAtomicAndSettingsCanInheritAgain(): void
    {
        setting('AuthSecurity.recordActiveDate', true);
        $draft = $this->manager->draft(self::AUTHOR, 0, ['AuthSecurity.recordActiveDate' => '0'], []);
        $other = $this->manager->draft(self::AUTHOR, 0, ['AuthSecurity.dataExportMaxRecords' => '30'], []);

        $this->manager->publish($draft, self::AUTHOR);
        $this->assertSame(['generation' => 1, 'id' => $draft, 'values' => ['AuthSecurity.recordActiveDate' => false]], $this->store->active());

        try {
            $this->manager->publish($other, self::AUTHOR);
            $this->fail('A draft based on an older generation must not publish.');
        } catch (ConfigurationException $e) {
            $this->assertSame(409, $e->getCode());
        }

        Services::injectMock('request', Services::request(null, false));
        $this->assertFalse(setting('AuthSecurity.recordActiveDate'));

        $restore = $this->manager->draft(self::AUTHOR, 1, [], ['AuthSecurity.recordActiveDate']);
        $this->manager->publish($restore, self::AUTHOR);
        Services::injectMock('request', Services::request(null, false));
        $this->assertTrue(setting('AuthSecurity.recordActiveDate'));
        $this->assertSame(['publish', 'draft', 'publish', 'draft', 'draft'], array_column($this->store->history(), 'operation'));
    }

    public function testOperatorCanPublishAReviewedDraftAndCannotReplayConfirmation(): void
    {
        $this->routes();
        $operator                                          = fake(UserModel::class);
        $this->policy->operators[(string) $operator->uuid] = [ConfigurationAccess::VIEW, ConfigurationAccess::EDIT, ConfigurationAccess::PUBLISH];
        $this->visit($this->proof($operator))->assertStatus(200);
        $security = service('security');

        $draft = $this->withSession()->post('admin/auth/config/drafts', [
            $security->getTokenName() => $security->getHash(),
            'base'                    => '0',
            'values'                  => ['AuthSecurity.recordActiveDate' => '0'],
        ]);
        $draft->assertRedirect();
        $id = basename((string) $draft->getRedirectUrl());

        $review = $this->withSession()->get('admin/auth/config/revisions/' . $id);
        $review->assertStatus(200);
        $this->assertSame(1, preg_match('/name="confirmation" value="([a-f0-9]{64})"/', (string) $review->response()->getBody(), $matches));

        $destination = 'admin/auth/config/revisions/' . $id . '/publish';
        $this->withSession()->post($destination, [
            $security->getTokenName() => $security->getHash(),
            'confirmation'            => $matches[1],
        ])->assertRedirect();
        $this->assertSame(1, $this->store->active()['generation']);

        $this->withSession()->post($destination, [
            $security->getTokenName() => $security->getHash(),
            'confirmation'            => $matches[1],
        ])->assertStatus(409);
        $this->assertSame(1, $this->store->active()['generation']);
    }

    public function testAuditFailureRollsBackPublication(): void
    {
        $draft  = $this->manager->draft(self::AUTHOR, 0, ['AuthSecurity.recordActiveDate' => '0'], []);
        $tables = array_replace($this->policy->tables, ['events' => 'auth_test_missing_audit_table']);
        $store  = new ConfigurationRevisionStore($this->db, $tables);

        try {
            $store->publish($draft, self::AUTHOR, 0);
            $this->fail('A publication without its audit event must fail.');
        } catch (ConfigurationException $e) {
            $this->assertSame(503, $e->getCode());
        }

        $this->assertSame(0, $this->store->active()['generation']);
        $this->assertNull($this->store->revision($draft)['generation']);
        $this->manager->publish($draft, self::AUTHOR);
        $this->assertSame(1, $this->store->active()['generation']);
    }

    public function testCriticalDraftRequiresDifferentAuthorizedApprover(): void
    {
        $draft = $this->manager->draft(self::AUTHOR, 0, ['Auth.allowRegistration' => '0'], []);

        try {
            $this->manager->publish($draft, self::AUTHOR);
            $this->fail('A critical setting cannot be published without approval.');
        } catch (ConfigurationException $e) {
            $this->assertSame(409, $e->getCode());
        }

        $this->manager->approve($draft, self::APPROVER);
        $this->db->table($this->policy->tables['revisions'])->where('id', $draft)
            ->update(['approved_at' => time() - $this->policy->approvalLifetime]);

        try {
            $this->manager->publish($draft, self::AUTHOR);
            $this->fail('An expired approval must not authorize publication.');
        } catch (ConfigurationException $e) {
            $this->assertSame(409, $e->getCode());
        }
        $this->assertSame(0, $this->store->active()['generation']);

        $draft = $this->manager->draft(self::AUTHOR, 0, ['Auth.allowRegistration' => '0'], []);
        $this->manager->approve($draft, self::APPROVER);
        $this->manager->publish($draft, self::AUTHOR);

        $this->assertSame(['Auth.allowRegistration' => false], $this->store->active()['values']);
        $this->assertSame(self::APPROVER, $this->store->revision($draft)['approver']);
    }

    public function testRawSecretsAndDeploymentKeysAreRejected(): void
    {
        foreach (['AuthLdap.bindPassword', 'Auth.userProvider', 'AuthSecurity.auditRetentionDays.unknown'] as $key) {
            try {
                $this->manager->draft(self::AUTHOR, 0, [$key => 'example'], []);
                $this->fail('The requested key must not be editable.');
            } catch (ConfigurationException $e) {
                $this->assertSame(422, $e->getCode());
            }
        }

        $this->assertSame([], $this->store->history());
    }

    public function testLdapSecretReferenceIsValidatedBeforeActivationAndRedacted(): void
    {
        $provider = new class () implements ConfigurationSecretProviderInterface {
            public function resolve(string $reference): ?string
            {
                return $reference === 'test-only-reference' ? 'test-only-secret' : null;
            }
        };
        $this->policy->secretProvider   = $provider::class;
        $this->policy->secretReferences = ['AuthLdap.bindPassword' => ['next' => 'test-only-reference']];
        $draft                          = $this->manager->draft(self::AUTHOR, 0, ['AuthLdap.bindPassword' => 'next'], []);
        $this->manager->approve($draft, self::APPROVER);

        $this->policy->secretReferences['AuthLdap.bindPassword']['next'] = 'missing-test-reference';

        try {
            $this->manager->publish($draft, self::AUTHOR);
            $this->fail('A missing reference must prevent publication.');
        } catch (ConfigurationException $e) {
            $this->assertSame(503, $e->getCode());
        }
        $this->assertSame(0, $this->store->active()['generation']);

        $this->policy->secretReferences['AuthLdap.bindPassword']['next'] = 'test-only-reference';
        $this->manager->publish($draft, self::AUTHOR);

        $this->assertSame(['AuthLdap.bindPassword' => 'next'], $this->store->active()['values']);
        $this->assertSame('test-only-secret', setting('AuthLdap.bindPassword'));

        $this->routes();
        $operator                                          = fake(UserModel::class);
        $this->policy->operators[(string) $operator->uuid] = [ConfigurationAccess::VIEW, ConfigurationAccess::EDIT];
        $page                                              = $this->visit($this->proof($operator));
        $page->assertStatus(200);
        $page->assertDontSee('test-only-reference');
        $page->assertDontSee('test-only-secret');
    }

    public function testConsoleRecoversDefaultsWithTheWebPanelDisabled(): void
    {
        $draft = $this->manager->draft(self::AUTHOR, 0, ['AuthSecurity.recordActiveDate' => '0'], []);
        $this->manager->publish($draft, self::AUTHOR);
        $this->policy->enabled = false;

        $command = $this->getMockBuilder(ConfigurationCommand::class)
            ->setConstructorArgs([service('logger'), service('commands')])
            ->onlyMethods(['write'])
            ->getMock();
        $command->expects($this->once())->method('write')->with($this->stringContains('Restored configuration as revision'));

        $this->assertSame(0, $command->run(['restore', 'defaults']));
        $this->assertSame(2, $this->store->active()['generation']);
        $this->assertSame([], $this->store->active()['values']);
        $event = $this->store->history()[0];
        $this->assertSame('restore', $event['operation']);
        $this->assertSame('console', $event['actor']);
    }

    public function testOrganizationInventoryKeepsScopesAndNeverDisplaysTokens(): void
    {
        $this->routes();
        $operator                                = fake(UserModel::class);
        $allowed                                 = service('organizationRepository')->create(['name' => 'Scoped organization'], $operator);
        $foreign                                 = service('organizationRepository')->create(['name' => 'Foreign organization'], $operator);
        $token                                   = service('scimTokenRepository')->issue($allowed->id, 'Directory token');
        $uuid                                    = (string) $operator->uuid;
        $this->policy->operators[$uuid]          = [ConfigurationAccess::ORGANIZATION_VIEW];
        $this->policy->organizationScopes[$uuid] = [(string) $allowed->uuid];

        $page = $this->visit($this->proof($operator), 'admin/auth/config/integrations/organizations/' . $allowed->uuid);
        $page->assertStatus(200);
        $page->assertSee('Directory token');
        $page->assertDontSee($token['raw']);

        $this->visit($this->proof($operator), 'admin/auth/config/integrations/organizations/' . $foreign->uuid)->assertStatus(404);
        $this->visit($this->proof($operator), 'admin/auth/config/integrations/oidc')->assertStatus(403);
        $this->visit($this->proof($operator))->assertStatus(403);
    }

    public function testScimRotationIsScopedApprovedAndDisclosesTheReplacementOnce(): void
    {
        $this->routes();
        $author       = fake(UserModel::class);
        $reviewer     = fake(UserModel::class);
        $foreign      = fake(UserModel::class);
        $organization = service('organizationRepository')->create(['name' => 'SCIM administration'], $author);
        $scope        = (string) $organization->uuid;
        $tokens       = service('scimTokenRepository');
        $previous     = $tokens->issue($organization->id, 'Previous token');

        $this->policy->operators[(string) $author->uuid]            = [ConfigurationAccess::ORGANIZATION_VIEW, ConfigurationAccess::SCIM_MANAGE];
        $this->policy->operators[(string) $reviewer->uuid]          = [ConfigurationAccess::ORGANIZATION_VIEW, ConfigurationAccess::INTEGRATION_APPROVE];
        $this->policy->operators[(string) $foreign->uuid]           = [ConfigurationAccess::ORGANIZATION_VIEW, ConfigurationAccess::INTEGRATION_APPROVE];
        $this->policy->organizationScopes[(string) $author->uuid]   = [$scope];
        $this->policy->organizationScopes[(string) $reviewer->uuid] = [$scope];

        $organizationPath = 'admin/auth/config/integrations/organizations/' . $scope;
        $this->visit($this->proof($author), $organizationPath)->assertStatus(200);
        $draft = $this->postWithCsrf($organizationPath . '/scim', [
            'operation' => 'rotate', 'target' => $previous['token']->uuid, 'name' => 'Replacement', 'days' => '20',
        ]);
        $draft->assertRedirect();
        $id   = basename((string) $draft->getRedirectUrl());
        $path = 'admin/auth/config/integrations/requests/' . $id;
        $this->visit($this->proof($author), $path)->assertDontSee('Execute request');
        $this->visit($this->proof($foreign), $path)->assertStatus(404);
        $review = $this->visit($this->proof($reviewer), $path);
        $review->assertSee('Replacement');
        $this->postWithCsrf($path . '/approve', ['confirmation' => $this->confirmationFrom($review)])->assertRedirect();
        $this->assertInstanceOf(ScimToken::class, $tokens->findUsable($previous['raw']));

        $review       = $this->visit($this->proof($author), $path);
        $confirmation = $this->confirmationFrom($review);
        $result       = $this->postWithCsrf($path . '/execute', ['confirmation' => $confirmation]);
        $result->assertStatus(200);
        $this->assertSame(1, preg_match('/scim_[0-9a-f]{64}/', (string) $result->response()->getBody(), $match));
        $this->assertContains('no-store', array_map(trim(...), explode(',', $result->response()->getHeaderLine('Cache-Control'))));
        $this->assertNull($tokens->findUsable($previous['raw']));
        $replacement = $tokens->findUsable($match[0]);
        $this->assertInstanceOf(ScimToken::class, $replacement);

        $stored = ConfigurationIntegrationStore::connect($this->policy)->request($id);
        $this->assertSame($replacement->uuid, $stored['resultId']);
        $this->assertSame((string) $reviewer->uuid, $stored['approver']);
        $this->visit($this->proof($author), $path)->assertDontSee($match[0]);
        $this->postWithCsrf($path . '/execute', ['confirmation' => $confirmation])->assertStatus(409);
    }

    public function testScimRequestsCanIssueAndRevokeAndAnObsoleteRotationCannotIssueAToken(): void
    {
        $organization                            = service('organizationRepository')->create(['name' => 'SCIM operations'], fake(UserModel::class));
        $scope                                   = (string) $organization->uuid;
        $this->policy->operators[self::AUTHOR]   = [ConfigurationAccess::ORGANIZATION_VIEW, ConfigurationAccess::SCIM_MANAGE];
        $this->policy->operators[self::APPROVER] = [ConfigurationAccess::ORGANIZATION_VIEW, ConfigurationAccess::INTEGRATION_APPROVE];
        $this->policy->organizationScopes        = [self::AUTHOR => [$scope], self::APPROVER => [$scope]];
        $store                                   = ConfigurationIntegrationStore::connect($this->policy);
        $integrations                            = new ConfigurationIntegrations(new ConfigurationAccess($this->policy), $store);

        $issue = $integrations->draftScim(self::AUTHOR, $scope, ['operation' => 'issue', 'name' => 'Directory', 'days' => '30']);
        $integrations->approve($issue, self::APPROVER);
        $issued = $integrations->execute($issue, self::AUTHOR);
        $this->assertNotNull($issued['secret']);
        $this->assertInstanceOf(ScimToken::class, service('scimTokenRepository')->findUsable($issued['secret']));

        $rotate = $integrations->draftScim(self::AUTHOR, $scope, ['operation' => 'rotate', 'target' => $issued['id'], 'name' => 'New directory', 'days' => '30']);
        $revoke = $integrations->draftScim(self::AUTHOR, $scope, ['operation' => 'revoke', 'target' => $issued['id']]);
        $integrations->approve($rotate, self::APPROVER);
        $integrations->approve($revoke, self::APPROVER);
        $revoked = $integrations->execute($revoke, self::AUTHOR);
        $this->assertNull($revoked['secret']);
        $this->assertNull(service('scimTokenRepository')->findUsable($issued['secret']));

        try {
            $integrations->execute($rotate, self::AUTHOR);
            $this->fail('A request for a revoked token must fail.');
        } catch (ConfigurationException $e) {
            $this->assertSame(409, $e->getCode());
        }
        $this->assertNull($store->request($rotate)['completedAt']);
        $this->assertCount(1, service('scimTokenRepository')->forOrganization($organization->id));
    }

    public function testOidcClientLifecycleRequiresApprovalAndRejectsAnObsoleteRotation(): void
    {
        $this->policy->operators[self::AUTHOR]   = [ConfigurationAccess::OIDC_VIEW, ConfigurationAccess::OIDC_MANAGE];
        $this->policy->operators[self::APPROVER] = [ConfigurationAccess::OIDC_VIEW, ConfigurationAccess::INTEGRATION_APPROVE];
        $store                                   = ConfigurationIntegrationStore::connect($this->policy);
        $integrations                            = new ConfigurationIntegrations(new ConfigurationAccess($this->policy), $store);
        $clients                                 = service('oidcClientRepository');
        $create                                  = $integrations->draftOidc(self::AUTHOR, [
            'operation'    => 'create',
            'name'         => 'Example relying party',
            'redirectUris' => 'https://app.example.test/callback',
            'scopes'       => 'openid email',
        ]);
        $this->assertSame([], $clients->all());
        $integrations->approve($create, self::APPROVER);
        $created = $integrations->execute($create, self::AUTHOR);
        $client  = $clients->findByClientId($created['id']);
        $this->assertNotNull($created['secret']);
        $this->assertInstanceOf(OidcClient::class, $client);
        $this->assertFalse($client->isFirstParty());
        $this->assertTrue($clients->verifySecret($client, $created['secret']));
        $this->assertSame(['openid', 'email'], $client->allowedScopes());

        $rotate           = ['operation' => 'rotate', 'target' => $created['id']];
        $firstRotation    = $integrations->draftOidc(self::AUTHOR, $rotate);
        $obsoleteRotation = $integrations->draftOidc(self::AUTHOR, $rotate);
        $integrations->approve($firstRotation, self::APPROVER);
        $integrations->approve($obsoleteRotation, self::APPROVER);
        $replacement = $integrations->execute($firstRotation, self::AUTHOR);
        $changed     = $clients->findByClientId($created['id']);
        $this->assertNotNull($replacement['secret']);
        $this->assertInstanceOf(OidcClient::class, $changed);
        $this->assertFalse($clients->verifySecret($changed, $created['secret']));
        $this->assertTrue($clients->verifySecret($changed, $replacement['secret']));

        try {
            $integrations->execute($obsoleteRotation, self::AUTHOR);
            $this->fail('A request for the previous credential must not overwrite the replacement.');
        } catch (ConfigurationException $e) {
            $this->assertSame(409, $e->getCode());
        }
        $this->assertNull($store->request($obsoleteRotation)['completedAt']);

        $rename = $integrations->draftOidc(self::AUTHOR, ['operation' => 'rename', 'target' => $created['id'], 'name' => 'Updated client']);
        $integrations->approve($rename, self::APPROVER);
        $integrations->execute($rename, self::AUTHOR);
        $this->assertSame('Updated client', $clients->findByClientId($created['id'])?->name);

        $revoke = $integrations->draftOidc(self::AUTHOR, ['operation' => 'revoke', 'target' => $created['id']]);
        $integrations->approve($revoke, self::APPROVER);
        $this->assertSame(['id' => $created['id'], 'secret' => null], $integrations->execute($revoke, self::AUTHOR));
        $this->assertTrue($clients->findByClientId($created['id'])->isRevoked());
    }

    public function testOidcDraftFormRequiresTheManagementCapability(): void
    {
        $this->routes();
        $operator                       = fake(UserModel::class);
        $uuid                           = (string) $operator->uuid;
        $this->policy->operators[$uuid] = [ConfigurationAccess::OIDC_VIEW];
        $path                           = 'admin/auth/config/integrations/oidc';
        $input                          = ['operation' => 'create', 'name' => 'Example relying party', 'redirectUris' => 'https://app.example.test/callback'];

        $this->visit($this->proof($operator), $path)->assertDontSee('Register client');
        $this->postWithCsrf($path, $input)->assertStatus(403);

        $this->policy->operators[$uuid][] = ConfigurationAccess::OIDC_MANAGE;
        $this->visit($this->proof($operator), $path)->assertSee('Register client');
        $draft = $this->postWithCsrf($path, $input);
        $draft->assertRedirect();
        $id = basename((string) $draft->getRedirectUrl());
        $this->visit($this->proof($operator), 'admin/auth/config/integrations/requests/' . $id)
            ->assertSee('https://app.example.test/callback');
    }

    public function testSsoMetadataChangesAreScopedAndPreserveTheProviderCredential(): void
    {
        $this->routes();
        $author            = fake(UserModel::class);
        $reviewer          = fake(UserModel::class);
        $orgs              = service('organizationRepository');
        $organization      = $orgs->create(['name' => 'SSO administration'], $author);
        $foreign           = $orgs->create(['name' => 'Other SSO organization'], $reviewer);
        $scope             = (string) $organization->uuid;
        $repository        = service('ssoConnectionRepository');
        $config            = ['issuer' => 'https://idp.example.test', 'client_id' => 'sso-test', 'client_secret' => 'sso-test-client-secret'];
        $connection        = $repository->create($organization->id, 'oidc', 'SSO service', ['corp.test'], $config, ['enabled' => true]);
        $foreignConnection = $repository->create($foreign->id, 'oidc', 'Foreign SSO', ['other.test'], $config, ['enabled' => true]);

        $this->policy->operators[(string) $author->uuid]            = [ConfigurationAccess::ORGANIZATION_VIEW, ConfigurationAccess::SSO_MANAGE];
        $this->policy->operators[(string) $reviewer->uuid]          = [ConfigurationAccess::ORGANIZATION_VIEW, ConfigurationAccess::INTEGRATION_APPROVE];
        $this->policy->organizationScopes[(string) $author->uuid]   = [$scope];
        $this->policy->organizationScopes[(string) $reviewer->uuid] = [$scope];

        $path = 'admin/auth/config/integrations/organizations/' . $scope;
        $this->visit($this->proof($author), $path)->assertSee('Disable connection');
        $this->postWithCsrf($path . '/sso', ['operation' => 'disable', 'target' => $foreignConnection->uuid])->assertStatus(404);
        $draft = $this->postWithCsrf($path . '/sso', ['operation' => 'disable', 'target' => $connection->uuid]);
        $draft->assertRedirect();
        $id         = basename((string) $draft->getRedirectUrl());
        $reviewPath = 'admin/auth/config/integrations/requests/' . $id;
        $review     = $this->visit($this->proof($reviewer), $reviewPath);
        $review->assertDontSee($config['client_secret']);
        $this->postWithCsrf($reviewPath . '/approve', ['confirmation' => $this->confirmationFrom($review)])->assertRedirect();

        $review = $this->visit($this->proof($author), $reviewPath);
        $result = $this->postWithCsrf($reviewPath . '/execute', ['confirmation' => $this->confirmationFrom($review)]);
        $result->assertStatus(200);
        $result->assertDontSee($config['client_secret']);
        $updated = $repository->findByUuid((string) $connection->uuid);
        $this->assertInstanceOf(SsoConnection::class, $updated);
        $this->assertFalse($updated->enabled);
        $this->assertSame($connection->config, $updated->config);
        $this->assertTrue($repository->findByUuid((string) $foreignConnection->uuid)?->enabled);
    }

    private function routes(): void
    {
        $routes = service('routes');
        $routes->resetRoutes();
        auth()->configurationRoutes($routes);
        Services::injectMock('routes', $routes);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function postWithCsrf(string $path, array $data): TestResponse
    {
        $security = service('security');

        return $this->withSession()->post($path, [$security->getTokenName() => $security->getHash()] + $data);
    }

    private function confirmationFrom(TestResponse $response): string
    {
        $this->assertSame(1, preg_match('/name="confirmation" value="([a-f0-9]{64})"/', (string) $response->response()->getBody(), $matches));

        return $matches[1];
    }

    /**
     * @param array<string, mixed> $session
     */
    private function visit(array $session, string $path = 'admin/auth/config'): TestResponse
    {
        Services::resetSingle('auth');

        return $this->withSession($session)->get($path);
    }

    /**
     * @return array<string, mixed>
     */
    private function proof(User $user): array
    {
        $now = time();

        return [
            setting('Auth.sessionConfig')['field'] => ['id' => $user->id],
            Session::AUTHENTICATED_AT_KEY          => $now - 1,
            MfaPolicy::PROOF_AT_KEY                => $now,
            MfaPolicy::PROOF_USER_KEY              => (string) $user->id,
            'password_confirmed_at'                => $now,
            'auth_step_up_user'                    => (string) $user->id,
            'auth_step_up_factor'                  => 'totp',
        ];
    }
}
