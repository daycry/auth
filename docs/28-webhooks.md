# Outbound webhooks

The library can notify other systems (SIEM, CRM, provisioning, chat-ops) of
account lifecycle events with signed HTTP `POST` requests.

The feature is **opt-in** (`Config\AuthWebhooks::$enabled = false`). While it is
disabled no request is made and nothing is stored.

## Configuration

Create `app/Config/AuthWebhooks.php` extending the library class (or use
`setting('AuthWebhooks.enabled', true)` etc.):

```php
<?php

namespace Config;

use Daycry\Auth\Config\AuthWebhooks as BaseAuthWebhooks;

class AuthWebhooks extends BaseAuthWebhooks
{
    public bool $enabled = true;

    public array $endpoints = [
        [
            'url'     => 'https://siem.example.com/hooks/auth',
            'secret'  => 'whsec_…',             // shared HMAC secret (keep it in .env)
            'events'  => '*',                   // or a list: ['user.banned', 'login.suspicious']
            'enabled' => true,
        ],
    ];
}
```

| Property | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Master switch. |
| `endpoints` | `[]` | `url`, `secret`, `events` (`'*'` or list of types), `enabled`. |
| `timeout` / `connectTimeout` | `3.0` / `2.0` s | Per attempt. The first attempt runs inside the triggering request. |
| `maxAttempts` | `6` | Total attempts, including the first one. |
| `backoff` | `[60, 300, 1800, 7200, 21600]` | Seconds before retry *n*; the last value repeats. |
| `allowHttp` | `false` | Allow `http://` endpoints (development only). |
| `allowPrivateNetworks` | `false` | Allow loopback/private/link-local/reserved destinations. |
| `includeIpAddress` | `false` | Add raw client IP addresses where an event has one. |
| `includePersonalData` | `false` | Add username, e-mail, failed-login identifier and user agent. |
| `redact` | `[]` | Dot paths removed from `data` before sending (e.g. `'token.scopes'`). |
| `retentionDays` | `30` | Default age for `auth:webhooks purge`. |

Keep secrets out of version control: `endpoints` is an array, so fill the
secret from the environment in the constructor of your config class, e.g.
`$this->endpoints[0]['secret'] = (string) env('AUTH_WEBHOOK_SECRET');`.

## Payload

```json
{
  "id": "0193b0d6-6a0e-7c41-9a51-2f0c7e3b9d11",
  "type": "user.banned",
  "created_at": "2026-11-18T10:15:00+00:00",
  "data": {"user": {"id": "0190f5c4-…-7b1a"}, "reason": "spam"}
}
```

- `id` is a UUIDv7, identical on every retry of the same event: use it to
  deduplicate.
- Users are identified by their **UUID** only. E-mail, username, user agent and
  failed-login identifiers are included only with `includePersonalData`; client
  IP addresses only with `includeIpAddress`.
- Secrets, tokens, codes, password hashes and token hashes are **never** sent.

| Type | Library event | `data` |
|---|---|---|
| `user.login` | `login` | `user` |
| `user.logout` | `logout` | `user` |
| `user.registered` | `register` | `user` |
| `login.failed` | `failedLogin` | `method` (`password`, `magic_link`, `magic_code`), `identifier`* |
| `login.magic_link` | `magicLogin` | `user` |
| `login.suspicious` | `suspicious-login` | `user`, `flags`, `ip_address`†, `user_agent`* |
| `user.banned` / `user.unbanned` | `user-banned` / `user-unbanned` | `user`, `reason` (ban) |
| `user.locked` | `user-locked` | `user`, `locked_until` |
| `mfa.verified` / `mfa.failed` | `two-factor-verified` / `two-factor-failed` | `user`, `method` |
| `access_token.created` | `access-token-created` | `user`, `token` (`id`, `name`, `scopes`) |
| `access_token.revoked` | `access-token-revoked` | `user`, `token` or `scope: "all"` |
| `oauth.login` / `oauth.unlinked` | `oauth-login` / `oauth-unlinked` | `user`, `provider` |
| `password.changed` / `password.reset` | `password-changed` / `passwordReset` | `user` |
| `email.changed` | `email-changed` | `user` |
| `user.deleted` | `account-deleted` | `user` |
| `session.remember_me_theft` | `remember-me-theft` | `user` |
| `oidc.backchannel_logout` | `oidc-backchannel-logout` | `user`, `provider`, `by_sid` |

\* only with `includePersonalData` · † only with `includeIpAddress`. A `user`
object is `{"id": "<uuid>"}`, plus `username`/`email` with `includePersonalData`.

Applications can send their own types:
`service('webhookDispatcher')->dispatch('order.flagged', ['order' => 42]);`
(subscribe endpoints to the type, or use `'*'`).

## Verifying the signature

Every request carries:

```
Content-Type: application/json
X-Auth-Webhook-Id: <payload id>
X-Auth-Webhook-Signature: t=1763460900,v1=5d2c…e9
```

`v1` is `hex(HMAC-SHA256(secret, t + "." + raw_body))`. A receiver must:

```php
$header = $_SERVER['HTTP_X_AUTH_WEBHOOK_SIGNATURE'] ?? '';
$body   = file_get_contents('php://input');

if (! preg_match('/^t=(\d+),v1=([0-9a-f]{64})$/', $header, $m)
    || abs(time() - (int) $m[1]) > 300                                   // reject stale/replayed
    || ! hash_equals(hash_hmac('sha256', $m[1] . '.' . $body, $secret), $m[2])) {
    http_response_code(400);
    exit;
}
// Then deduplicate on the payload id.
```

Each retry is signed again with a fresh `t`, so keep the tolerance window and
de-duplicate on `id`.

## Delivery and retries

- The first attempt is made synchronously when the event fires, with the
  short timeouts above. It never breaks the triggering request: every error is
  caught and logged (`warning`).
- Any `2xx` is success. Other statuses, redirects (redirects are never
  followed), timeouts and network errors are failures.
- A failure is persisted in `auth_webhook_deliveries` (migration
  `2026-11-18-120200`, `Config\Auth::$tables['webhook_deliveries']`) with the
  exact body, the attempt count, the last status/error and the next attempt
  time. Successful first attempts are not stored.
- After `maxAttempts` attempts the delivery is marked `failed`.
- A destination refused by the SSRF guard (below) is marked `failed`
  immediately.

Schedule the retry worker (every minute is fine):

```bash
php spark auth:webhooks retry            # send due deliveries (batch of 100)
php spark auth:webhooks retry --limit 500
php spark auth:webhooks list [--status pending|failed|delivered] [--limit 50]
php spark auth:webhooks purge [--days 30]  # delete delivered/failed rows older than N days
```

Each retry claims its row (optimistic update) before sending, so concurrent
workers do not send the same attempt twice. A delivery whose endpoint was
removed from the configuration is marked `failed`.

## SSRF protection

Before every attempt the destination is checked:

1. `https` only (unless `allowHttp`), no user-info (`user:pass@`).
2. The host is resolved (A and AAAA). **Every** address must be public:
   loopback, private (RFC 1918, `fc00::/7`), link-local (`169.254/16`,
   `fe80::/10`), CGNAT `100.64/10`, multicast, documentation, benchmarking,
   `0.0.0.0/8`, `240/4`, and IPv6 forms embedding IPv4 (`::ffff:0:0/96`,
   `64:ff9b::/96`, `2002::/16`) checked against the IPv4 rules. Unresolvable
   hosts are refused. `allowPrivateNetworks` lifts the address check.
3. The connection is **pinned** to the vetted address (`CURLOPT_RESOLVE`), so a
   DNS answer that changes between the check and the connection (DNS
   rebinding) cannot redirect the request. Redirects are not followed.

## Extending

- `service('webhookDispatcher')` returns a
  `Daycry\Auth\Interfaces\WebhookDispatcherInterface`. The default
  `Daycry\Auth\Libraries\Webhooks\WebhookDispatcher` takes a
  `WebhookTransportInterface` (default: cURL) and a `WebhookUrlGuard`; replace
  the transport to route through a proxy or a queue, or the whole dispatcher to
  publish to a message bus.
- Listeners live in `src/Config/Events.php` and map each library event through
  `Daycry\Auth\Libraries\Webhooks\WebhookPayloads`.
