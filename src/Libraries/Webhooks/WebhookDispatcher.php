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

namespace Daycry\Auth\Libraries\Webhooks;

use CodeIgniter\I18n\Time;
use Daycry\Auth\Config\AuthWebhooks;
use Daycry\Auth\Interfaces\WebhookDispatcherInterface;
use Daycry\Auth\Interfaces\WebhookTransportInterface;
use Daycry\Auth\Models\WebhookDeliveryModel;
use InvalidArgumentException;
use Throwable;

/**
 * Signs and delivers webhook events (docs/28-webhooks.md).
 *
 * Payload `{id, type, created_at, data}`; headers `X-Auth-Webhook-Id` and
 * `X-Auth-Webhook-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t.".".body)>`.
 * One synchronous attempt per endpoint; failures are persisted and retried
 * with backoff by `php spark auth:webhooks retry`.
 */
class WebhookDispatcher implements WebhookDispatcherInterface
{
    public function __construct(
        protected WebhookTransportInterface $transport,
        protected WebhookUrlGuard $guard,
    ) {
    }

    /**
     * {@inheritDoc}
     */
    public function isEnabled(): bool
    {
        return $this->config()->enabled;
    }

    /**
     * {@inheritDoc}
     */
    public function dispatch(string $type, array $data): void
    {
        try {
            $config = $this->config();
            if (! $config->enabled) {
                return;
            }

            $endpoints = $this->endpointsFor($type, $config);
            if ($endpoints === []) {
                return;
            }

            $payload = [
                'id'         => service('uuid')->uuid7()->toRfc4122(),
                'type'       => $type,
                'created_at' => Time::now('UTC')->format(DATE_ATOM),
                'data'       => $this->redact($data, $config->redact),
            ];
            $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (Throwable $e) {
            log_message('warning', 'Webhook {type} could not be prepared: {message}', ['type' => $type, 'message' => $e->getMessage()]);

            return;
        }

        foreach ($endpoints as $endpoint) {
            try {
                $this->deliverFirst($endpoint, $payload['id'], $type, $body, $config);
            } catch (Throwable $e) {
                log_message('warning', 'Webhook {type} delivery failed: {message}', ['type' => $type, 'message' => $e->getMessage()]);
            }
        }
    }

    /**
     * {@inheritDoc}
     */
    public function retryDue(int $limit = 100): array
    {
        $result = ['sent' => 0, 'failed' => 0, 'dead' => 0];
        $config = $this->config();
        if (! $config->enabled) {
            return $result;
        }

        $model = $this->model();
        $rows  = $model->where('status', WebhookDeliveryModel::STATUS_PENDING)
            ->where('next_attempt_at <=', $this->now())
            ->orderBy('next_attempt_at', 'ASC')->orderBy('id', 'ASC')
            ->findAll(max(1, min(1000, $limit)));

        foreach ($rows as $row) {
            // Claim the row so concurrent workers skip it.
            $lease = Time::now()->addSeconds((int) ceil($config->timeout + $config->connectTimeout) + 60)->format('Y-m-d H:i:s');
            $model->builder()->where('id', $row['id'])->where('attempts', $row['attempts'])
                ->where('status', WebhookDeliveryModel::STATUS_PENDING)
                ->update(['next_attempt_at' => $lease, 'updated_at' => $this->now()]);
            if ($model->builder()->db()->affectedRows() !== 1) {
                continue;
            }

            $attempts = (int) $row['attempts'] + 1;
            $endpoint = $this->endpointByUrl((string) $row['endpoint_url'], $config);

            if ($endpoint === null) {
                $this->update((int) $row['id'], ['status' => WebhookDeliveryModel::STATUS_FAILED, 'last_error' => 'endpoint no longer configured']);
                $result['dead']++;

                continue;
            }

            [$ok, $status, $error, $permanent] = $this->attempt($endpoint, (string) $row['event_id'], (string) $row['payload'], $config);

            if ($ok) {
                $this->update((int) $row['id'], [
                    'status'       => WebhookDeliveryModel::STATUS_DELIVERED,
                    'attempts'     => $attempts,
                    'last_status'  => $status,
                    'last_error'   => null,
                    'delivered_at' => $this->now(),
                ]);
                $result['sent']++;
            } elseif ($permanent || $attempts >= $config->maxAttempts) {
                $this->update((int) $row['id'], ['status' => WebhookDeliveryModel::STATUS_FAILED, 'attempts' => $attempts, 'last_status' => $status, 'last_error' => $error]);
                $result['dead']++;
            } else {
                $this->update((int) $row['id'], [
                    'attempts'        => $attempts,
                    'last_status'     => $status,
                    'last_error'      => $error,
                    'next_attempt_at' => $this->nextAttempt($attempts, $config),
                ]);
                $result['failed']++;
            }
        }

        return $result;
    }

    /**
     * Deletes delivered and failed rows last touched more than $days ago.
     */
    public function purge(int $days): int
    {
        $cutoff  = Time::now()->subDays(max(0, $days))->format('Y-m-d H:i:s');
        $builder = $this->model()->builder();
        $builder->whereIn('status', [WebhookDeliveryModel::STATUS_DELIVERED, WebhookDeliveryModel::STATUS_FAILED])
            ->where('updated_at <', $cutoff)->delete();

        return $builder->db()->affectedRows();
    }

    /**
     * Recent deliveries, newest first.
     *
     * @return list<array<string, mixed>>
     */
    public function recent(?string $status = null, int $limit = 50): array
    {
        $builder = $this->model()->orderBy('id', 'DESC');
        if ($status !== null) {
            $builder = $builder->where('status', $status);
        }

        return $builder->findAll(max(1, min(500, $limit)));
    }

    /**
     * First, synchronous attempt; a failure is persisted for retry.
     *
     * @param array<string, mixed> $endpoint
     */
    protected function deliverFirst(array $endpoint, string $eventId, string $type, string $body, AuthWebhooks $config): void
    {
        [$ok, $status, $error, $permanent] = $this->attempt($endpoint, $eventId, $body, $config);
        if ($ok) {
            return;
        }

        $dead = $permanent || $config->maxAttempts <= 1;
        $this->model()->insert([
            'event_id'        => $eventId,
            'event_type'      => mb_substr($type, 0, 64),
            'endpoint_url'    => (string) $endpoint['url'],
            'payload'         => $body,
            'status'          => $dead ? WebhookDeliveryModel::STATUS_FAILED : WebhookDeliveryModel::STATUS_PENDING,
            'attempts'        => 1,
            'last_status'     => $status,
            'last_error'      => $error,
            'next_attempt_at' => $dead ? null : $this->nextAttempt(1, $config),
            'created_at'      => $this->now(),
            'updated_at'      => $this->now(),
        ]);
        log_message('warning', 'Webhook {type} to {host} failed: {error}', [
            'type'  => $type,
            'host'  => (string) parse_url((string) $endpoint['url'], PHP_URL_HOST),
            'error' => (string) $error,
        ]);
    }

    /**
     * One signed attempt.
     *
     * @param array<string, mixed> $endpoint
     *
     * @return array{0: bool, 1: int|null, 2: string|null, 3: bool} [delivered, status, error, permanent failure]
     */
    protected function attempt(array $endpoint, string $eventId, string $body, AuthWebhooks $config): array
    {
        $secret = $endpoint['secret'] ?? null;
        if (! is_string($secret) || $secret === '') {
            return [false, null, 'endpoint has no secret', true];
        }

        try {
            $target = $this->guard->check((string) $endpoint['url'], $config->allowHttp, $config->allowPrivateNetworks);
        } catch (InvalidArgumentException $e) {
            return [false, null, 'destination refused: ' . $e->getMessage(), true];
        }

        $timestamp = (string) Time::now()->getTimestamp();
        $headers   = [
            'Content-Type'             => 'application/json',
            'User-Agent'               => 'daycry-auth-webhooks/1',
            'X-Auth-Webhook-Id'        => $eventId,
            'X-Auth-Webhook-Signature' => 't=' . $timestamp . ',v1=' . hash_hmac('sha256', $timestamp . '.' . $body, $secret),
        ];

        try {
            $status = $this->transport->send((string) $endpoint['url'], $body, $headers, $target['ip'], $config->timeout, $config->connectTimeout);
        } catch (Throwable $e) {
            return [false, null, mb_substr($e->getMessage(), 0, 255), false];
        }

        return $status >= 200 && $status < 300
            ? [true, $status, null, false]
            : [false, $status, 'HTTP ' . $status, false];
    }

    /**
     * Enabled endpoints subscribed to $type.
     *
     * @return list<array<string, mixed>>
     */
    protected function endpointsFor(string $type, AuthWebhooks $config): array
    {
        $matches = [];

        foreach ($config->endpoints as $endpoint) {
            if (! is_string($endpoint['url'] ?? null) || $endpoint['url'] === '' || ($endpoint['enabled'] ?? true) === false) {
                continue;
            }

            $events = $endpoint['events'] ?? '*';
            if ($events === '*' || $events === $type || (is_array($events) && (in_array('*', $events, true) || in_array($type, $events, true)))) {
                $matches[] = $endpoint;
            }
        }

        return $matches;
    }

    /**
     * The enabled endpoint configured with $url.
     *
     * @return array<string, mixed>|null
     */
    protected function endpointByUrl(string $url, AuthWebhooks $config): ?array
    {
        foreach ($config->endpoints as $endpoint) {
            if (($endpoint['url'] ?? null) === $url && ($endpoint['enabled'] ?? true) !== false) {
                return $endpoint;
            }
        }

        return null;
    }

    /**
     * Removes the configured dot paths from $data.
     *
     * @param array<string, mixed> $data
     * @param list<string>         $paths
     *
     * @return array<string, mixed>
     */
    protected function redact(array $data, array $paths): array
    {
        foreach ($paths as $path) {
            $segments = explode('.', (string) $path);
            $last     = array_pop($segments);
            $node     = &$data;

            foreach ($segments as $segment) {
                if (! is_array($node[$segment] ?? null)) {
                    continue 2;
                }
                $node = &$node[$segment];
            }
            unset($node[$last], $node);
        }

        return $data;
    }

    /**
     * When retry number $attempts (1-based) is due.
     */
    protected function nextAttempt(int $attempts, AuthWebhooks $config): string
    {
        $backoff = $config->backoff === [] ? [60] : $config->backoff;
        $delay   = (int) $backoff[min($attempts, count($backoff)) - 1];

        return Time::now()->addSeconds(max(1, $delay))->format('Y-m-d H:i:s');
    }

    /**
     * @param array<string, mixed> $data
     */
    private function update(int $id, array $data): void
    {
        $this->model()->builder()->where('id', $id)->update($data + ['updated_at' => $this->now()]);
    }

    private function now(): string
    {
        return Time::now()->format('Y-m-d H:i:s');
    }

    /**
     * Webhook configuration.
     */
    protected function config(): AuthWebhooks
    {
        /** @var AuthWebhooks */
        return config('AuthWebhooks');
    }

    /**
     * Delivery storage.
     */
    protected function model(): WebhookDeliveryModel
    {
        /** @var WebhookDeliveryModel */
        return model(WebhookDeliveryModel::class);
    }
}
