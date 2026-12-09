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

namespace Tests\Libraries\Webhooks;

use CodeIgniter\Events\Events;
use CodeIgniter\I18n\Time;
use Config\Services;
use Daycry\Auth\Commands\WebhooksCommand;
use Daycry\Auth\Config\AuthWebhooks;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Webhooks\WebhookDispatcher;
use Daycry\Auth\Libraries\Webhooks\WebhookUrlGuard;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\DatabaseTestCase;
use Tests\Support\FakeWebhookTransport;

/**
 * T-10: signed outbound webhooks.
 *
 * @internal
 */
final class WebhookDispatcherTest extends DatabaseTestCase
{
    private const SECRET = 'whsec_test_secret';

    private FakeWebhookTransport $transport;

    /**
     * @var array<string, list<string>>
     */
    private array $dns = [
        'hooks.example.com'    => ['93.184.216.34'],
        'audit.example.com'    => ['2606:2800:220:1:248:1893:25c8:1946'],
        'internal.example.com' => ['10.0.0.5'],
        'mixed.example.com'    => ['93.184.216.34', '127.0.0.1'],
    ];

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->transport = new FakeWebhookTransport();
        $this->configure();
        $this->user = fake(UserModel::class, ['username' => 'hooked']);
    }

    protected function tearDown(): void
    {
        Time::setTestNow();
        WebhooksCommand::resetInputOutput();

        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function configure(array $overrides = []): void
    {
        $config            = config(AuthWebhooks::class);
        $config->enabled   = true;
        $config->endpoints = [
            ['url' => 'https://hooks.example.com/auth', 'secret' => self::SECRET, 'events' => '*', 'enabled' => true],
        ];
        $config->backoff = [60, 300];

        foreach ($overrides as $key => $value) {
            $config->{$key} = $value;
        }

        $dns   = $this->dns;
        $guard = new class ($dns) extends WebhookUrlGuard {
            /**
             * @param array<string, list<string>> $dns
             */
            public function __construct(private readonly array $dns)
            {
            }

            protected function resolve(string $host): array
            {
                return $this->dns[$host] ?? [];
            }
        };
        Services::injectMock('webhookDispatcher', new WebhookDispatcher($this->transport, $guard));
    }

    /**
     * @return array<string, mixed>
     */
    private function lastPayload(): array
    {
        $this->assertNotSame([], $this->transport->requests);

        return json_decode(end($this->transport->requests)['body'], true);
    }

    private function requestCount(): int
    {
        return count($this->transport->requests);
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function deliveries(): array
    {
        return $this->db->table($this->tables['webhook_deliveries'])->orderBy('id')->get()->getResultArray();
    }

    public function testDisabledSendsNothing(): void
    {
        $this->configure(['enabled' => false]);

        Events::trigger('login', $this->user);
        service('webhookDispatcher')->dispatch('user.login', ['x' => 1]);

        $this->assertSame([], $this->transport->requests);
        $this->assertSame([], $this->deliveries());
    }

    public function testLoginEventIsSignedAndIdentifiesTheUserByUuid(): void
    {
        Events::trigger('login', $this->user);

        $request = $this->transport->requests[0];
        $payload = json_decode($request['body'], true);
        $this->assertSame('https://hooks.example.com/auth', $request['url']);
        $this->assertSame('93.184.216.34', $request['ip']);
        $this->assertSame('user.login', $payload['type']);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $payload['id']);
        $this->assertSame(['user' => ['id' => $this->user->uuid]], $payload['data']);
        $this->assertSame($payload['id'], $request['headers']['X-Auth-Webhook-Id']);
        $this->assertSame('application/json', $request['headers']['Content-Type']);

        $this->assertMatchesRegularExpression('/^t=(\d+),v1=([0-9a-f]{64})$/', $request['headers']['X-Auth-Webhook-Signature']);
        preg_match('/^t=(\d+),v1=([0-9a-f]{64})$/', $request['headers']['X-Auth-Webhook-Signature'], $m);
        $this->assertEqualsWithDelta(time(), (int) $m[1], 5);
        $this->assertTrue(hash_equals(hash_hmac('sha256', $m[1] . '.' . $request['body'], self::SECRET), $m[2]));
        $this->assertSame([], $this->deliveries(), 'successful deliveries are not persisted');
    }

    public function testEndpointsOnlyReceiveSubscribedEvents(): void
    {
        $this->configure(['endpoints' => [
            ['url' => 'https://hooks.example.com/bans', 'secret' => 's1', 'events' => ['user.banned']],
            ['url' => 'https://audit.example.com/all', 'secret' => 's2', 'events' => '*'],
            ['url' => 'https://hooks.example.com/off', 'secret' => 's3', 'events' => '*', 'enabled' => false],
        ]]);

        Events::trigger('login', $this->user);
        $this->assertSame(['https://audit.example.com/all'], array_column($this->transport->requests, 'url'));

        $this->user->ban('spam');
        $urls = array_column($this->transport->requests, 'url');
        $this->assertContains('https://hooks.example.com/bans', $urls);
        $this->assertSame('user.banned', $this->lastPayload()['type']);
    }

    public function testPersonalDataAndIpsAreRedactedByDefault(): void
    {
        Events::trigger('suspicious-login', $this->user, ['new_ip'], '203.0.113.9', 'Mozilla/5.0');
        $data = $this->lastPayload()['data'];
        $this->assertSame(['user' => ['id' => $this->user->uuid], 'flags' => ['new_ip']], $data);

        Events::trigger('failedLogin', ['email' => 'victim@example.com', 'password' => 'hunter2']);
        $body = end($this->transport->requests)['body'];
        $this->assertStringNotContainsString('victim@example.com', $body);
        $this->assertStringNotContainsString('hunter2', $body);

        $this->configure(['includeIpAddress' => true, 'includePersonalData' => true, 'redact' => ['flags']]);
        Events::trigger('suspicious-login', $this->user, ['new_ip'], '203.0.113.9', 'Mozilla/5.0');
        $data = $this->lastPayload()['data'];
        $this->assertSame('203.0.113.9', $data['ip_address']);
        $this->assertSame('hooked', $data['user']['username']);
        $this->assertArrayNotHasKey('flags', $data);
    }

    public function testTokensAndSecretsNeverLeave(): void
    {
        $token = $this->user->generateAccessToken('ci', ['repo.read']);
        $body  = end($this->transport->requests)['body'];

        $this->assertSame('access_token.created', json_decode($body, true)['type']);
        $this->assertStringNotContainsString($token->raw_token, $body);
        $this->assertStringNotContainsString((string) $token->secret, $body);
        $this->assertSame(['repo.read'], json_decode($body, true)['data']['token']['scopes']);
    }

    public function testFailureIsPersistedAndRetriedWithBackoff(): void
    {
        $this->transport->statuses = [500, 200];
        Events::trigger('logout', $this->user);

        $rows = $this->deliveries();
        $this->assertCount(1, $rows);
        $this->assertSame('pending', $rows[0]['status']);
        $this->assertSame(1, (int) $rows[0]['attempts']);
        $this->assertSame(500, (int) $rows[0]['last_status']);
        $this->assertEqualsWithDelta(time() + 60, strtotime($rows[0]['next_attempt_at']), 5);

        // Not due yet.
        $this->assertSame(['sent' => 0, 'failed' => 0, 'dead' => 0], service('webhookDispatcher')->retryDue());
        $this->assertSame(1, $this->requestCount());

        Time::setTestNow(Time::now()->addSeconds(61));
        $this->assertSame(['sent' => 1, 'failed' => 0, 'dead' => 0], service('webhookDispatcher')->retryDue());
        $this->assertSame(2, $this->requestCount());
        $this->assertSame($this->transport->requests[0]['body'], $this->transport->requests[1]['body'], 'same event, same id');
        $this->assertSame('delivered', $this->deliveries()[0]['status']);
    }

    public function testMaxAttemptsMarksTheDeliveryFailed(): void
    {
        $this->configure(['maxAttempts' => 3]);
        $this->transport->statuses = [0];
        Events::trigger('logout', $this->user);

        foreach ([61, 301, 301] as $seconds) {
            Time::setTestNow(Time::now()->addSeconds($seconds));
            service('webhookDispatcher')->retryDue();
        }

        $row = $this->deliveries()[0];
        $this->assertSame('failed', $row['status']);
        $this->assertSame(3, (int) $row['attempts']);
        $this->assertCount(3, $this->transport->requests);
        $this->assertStringContainsString('timed out', (string) $row['last_error']);
    }

    public function testRedirectsCountAsFailures(): void
    {
        $this->transport->statuses = [302];
        Events::trigger('logout', $this->user);

        $this->assertSame('pending', $this->deliveries()[0]['status']);
    }

    public function testSsrfDestinationsAreRefused(): void
    {
        $blocked = [
            'http://hooks.example.com/plain',
            'https://internal.example.com/x',
            'https://mixed.example.com/x',
            'https://unknown.example.com/x',
            'https://user:pass@hooks.example.com/x',
            'https://127.0.0.1/x',
            'https://169.254.169.254/latest/meta-data',
            'https://[::1]/x',
            'https://[fd00::1]/x',
            'https://[fe80::1]/x',
            'https://[::ffff:127.0.0.1]/x',
            'https://[64:ff9b::a00:1]/x',
            'https://100.64.0.1/x',
            'https://0.0.0.0/x',
            'https://224.0.0.1/x',
            'ftp://hooks.example.com/x',
        ];
        $endpoints = array_map(static fn (string $url): array => ['url' => $url, 'secret' => 's', 'events' => '*'], $blocked);
        $this->configure(['endpoints' => $endpoints]);

        Events::trigger('logout', $this->user);

        $this->assertSame([], $this->transport->requests);
        $rows = $this->deliveries();
        $this->assertCount(count($blocked), $rows);

        foreach ($rows as $row) {
            $this->assertSame('failed', $row['status'], $row['endpoint_url']);
        }
    }

    public function testPrivateNetworksAndHttpCanBeAllowedExplicitly(): void
    {
        $this->configure([
            'allowHttp'            => true,
            'allowPrivateNetworks' => true,
            'endpoints'            => [['url' => 'http://internal.example.com/hook', 'secret' => 's', 'events' => '*']],
        ]);

        Events::trigger('logout', $this->user);

        $this->assertSame('10.0.0.5', $this->transport->requests[0]['ip']);
    }

    public function testCommandsListRetryAndPurge(): void
    {
        $this->transport->statuses = [503, 200];
        Events::trigger('logout', $this->user);

        $io = new MockInputOutput();
        WebhooksCommand::setInputOutput($io);
        command('auth:webhooks list');
        $this->assertStringContainsString('user.logout', $io->getOutputs());
        $this->assertStringContainsString('pending', $io->getOutputs());

        Time::setTestNow(Time::now()->addSeconds(61));
        command('auth:webhooks retry');
        $this->assertStringContainsString('1 delivered', $io->getOutputs());

        Time::setTestNow(Time::now()->addDays(40));
        command('auth:webhooks purge --days 30');
        $this->assertSame([], $this->deliveries());
    }
}
