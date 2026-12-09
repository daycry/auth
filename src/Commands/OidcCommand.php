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

namespace Daycry\Auth\Commands;

use CodeIgniter\Events\Events;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Interfaces\OidcClientRepositoryInterface;
use Daycry\Auth\Libraries\Jose\Jwk;
use InvalidArgumentException;
use Throwable;

/**
 * Manages the OpenID Connect provider: clients and signing keys.
 *
 * Usage:
 *   php spark auth:oidc client:create --name "My App" --redirect-uris https://app.example.com/cb
 *         [--post-logout-uris <uri,uri>] [--scopes "openid profile email"] [--auth-method client_secret_basic|client_secret_post|none] [--first-party]
 *   php spark auth:oidc client:list
 *   php spark auth:oidc client:revoke <client_id>
 *   php spark auth:oidc client:rotate-secret <client_id>
 *   php spark auth:oidc keys:generate <path> [--alg RS256|ES256]
 *
 * Client secrets are printed once and stored only as hashes. keys:generate
 * writes the private key to <path> and never prints it.
 */
class OidcCommand extends BaseCommand
{
    /**
     * @var string
     */
    protected $name = 'auth:oidc';

    /**
     * @var string
     */
    protected $description = 'Manage OpenID Connect provider clients and signing keys.';

    /**
     * @var string
     */
    protected $usage = <<<'EOL'
        auth:oidc client:create --name <name> --redirect-uris <uri,uri> [--post-logout-uris <uri,uri>] [--scopes "openid profile"] [--auth-method client_secret_basic|client_secret_post|none] [--first-party]
        auth:oidc client:list
        auth:oidc client:revoke <client_id>
        auth:oidc client:rotate-secret <client_id>
        auth:oidc keys:generate <path> [--alg RS256|ES256]
        EOL;

    /**
     * @var array<string, string>
     */
    protected $arguments = [
        'action' => 'client:create | client:list | client:revoke | client:rotate-secret | keys:generate',
        'target' => 'The client id (revoke, rotate-secret) or the key file path (keys:generate).',
    ];

    /**
     * @var array<string, string>
     */
    protected $options = [
        '--name'             => 'Client display name (client:create).',
        '--redirect-uris'    => 'Comma-separated exact redirect URIs (client:create).',
        '--post-logout-uris' => 'Comma-separated post-logout redirect URIs (client:create).',
        '--scopes'           => 'Space-separated scopes the client may request (default: openid profile email).',
        '--auth-method'      => 'client_secret_basic (default), client_secret_post or none (public client).',
        '--first-party'      => 'Skip the consent screen for this client.',
        '--alg'              => 'RS256 (default) or ES256 (keys:generate).',
    ];

    public function run(array $params): int
    {
        $action = (string) ($params[0] ?? '');
        $target = (string) ($params[1] ?? '');

        try {
            return match ($action) {
                'client:create'        => $this->createClient($params),
                'client:list'          => $this->listClients(),
                'client:revoke'        => $this->revokeClient($target),
                'client:rotate-secret' => $this->rotateSecret($target),
                'keys:generate'        => $this->generateKey($target, strtoupper((string) ($params['alg'] ?? 'RS256'))),
                default                => $this->unsupported(),
            };
        } catch (InvalidArgumentException $e) {
            $this->error($e->getMessage());

            return 1;
        } catch (Throwable $e) {
            $this->error('auth:oidc failed: ' . $e->getMessage());

            return 1;
        }
    }

    protected function clients(): OidcClientRepositoryInterface
    {
        return service('oidcClientRepository');
    }

    private function unsupported(): int
    {
        $this->error('Unsupported action. Supported: client:create, client:list, client:revoke, client:rotate-secret, keys:generate.');

        return 1;
    }

    /**
     * @param array<int|string, mixed> $params
     */
    private function createClient(array $params): int
    {
        $name     = trim((string) ($params['name'] ?? ''));
        $redirect = $this->list((string) ($params['redirect-uris'] ?? ''), ',');
        if ($name === '' || $redirect === []) {
            $this->error('Specify --name and --redirect-uris.');

            return 1;
        }

        $scopes = $this->list((string) ($params['scopes'] ?? 'openid profile email'), ' ');
        $result = $this->clients()->create(
            $name,
            $redirect,
            $this->list((string) ($params['post-logout-uris'] ?? ''), ','),
            $scopes,
            (string) ($params['auth-method'] ?? OidcClient::AUTH_BASIC),
            array_key_exists('first-party', $params),
        );

        $client = $result['client'];
        $this->write('Client created.', 'green');
        $this->write('client_id:     ' . $client->client_id);
        $this->write('auth method:   ' . $client->token_endpoint_auth_method);
        if ($result['secret'] !== null) {
            $this->write('client_secret: ' . $result['secret']);
            $this->write('Store the secret now: it is not shown again and cannot be recovered.', 'yellow');
        }

        return 0;
    }

    private function listClients(): int
    {
        $clients = $this->clients()->all();
        if ($clients === []) {
            $this->write('No OpenID Connect clients.');

            return 0;
        }

        foreach ($clients as $client) {
            $this->write(sprintf(
                '%s  %-30s  %-19s  %s%s%s',
                $client->client_id,
                $client->name,
                $client->token_endpoint_auth_method,
                $client->isFirstParty() ? 'first-party ' : '',
                $client->isRevoked() ? 'REVOKED ' : '',
                implode(' ', $client->allowedScopes()),
            ));
        }

        return 0;
    }

    private function revokeClient(string $clientId): int
    {
        if ($clientId === '') {
            $this->error('Specify the client id.');

            return 1;
        }

        $client = $this->clients()->findByClientId($clientId);
        if (! $client instanceof OidcClient || ! $this->clients()->revoke($clientId)) {
            $this->error('Client not found or already revoked.');

            return 1;
        }

        $tokens = service('oidcTokenRepository')->revokeForClient((int) $client->id);
        service('oidcConsentRepository')->revokeForClient((int) $client->id);
        service('auditLogger')->record('oidc.client_revoked', null, ['client_id' => $clientId, 'refresh_tokens' => $tokens]);
        Events::trigger('oidc-client-revoked', $clientId);

        $this->write('Client ' . $clientId . ' revoked (' . $tokens . ' refresh tokens revoked).', 'green');

        return 0;
    }

    private function rotateSecret(string $clientId): int
    {
        if ($clientId === '') {
            $this->error('Specify the client id.');

            return 1;
        }

        $secret = $this->clients()->rotateSecret($clientId);
        if ($secret === null) {
            $this->error('Client not found, revoked or public (public clients have no secret).');

            return 1;
        }

        service('auditLogger')->record('oidc.client_secret_rotated', null, ['client_id' => $clientId]);
        $this->write('New client_secret: ' . $secret);
        $this->write('The previous secret no longer works. This one is not shown again.', 'yellow');

        return 0;
    }

    /**
     * Writes a new private key (mode 0600) and prints only public data.
     */
    private function generateKey(string $path, string $alg): int
    {
        if ($path === '') {
            $this->error('Specify the path of the private key file to create.');

            return 1;
        }
        if (! in_array($alg, ['RS256', 'ES256'], true)) {
            $this->error('--alg must be RS256 or ES256.');

            return 1;
        }
        if (file_exists($path)) {
            $this->error('Refusing to overwrite ' . $path . '.');

            return 1;
        }
        if (! is_dir(dirname($path)) || ! is_writable(dirname($path))) {
            $this->error('The directory of ' . $path . ' is not writable.');

            return 1;
        }

        $key = openssl_pkey_new($alg === 'RS256'
            ? ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]
            : ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false || ! openssl_pkey_export($key, $pem)) {
            $this->error('OpenSSL could not generate the key.');

            return 1;
        }

        $old = umask(0077);

        try {
            $written = file_put_contents($path, $pem, LOCK_EX);
        } finally {
            umask($old);
        }
        if ($written === false) {
            $this->error('Could not write ' . $path . '.');

            return 1;
        }
        @chmod($path, 0600);

        try {
            $kid = Jwk::thumbprint(Jwk::fromPem($pem));
        } catch (JoseException) {
            $kid = bin2hex(random_bytes(8));
        }

        $this->write('Private key written to ' . $path . ' (keep it secret, outside the web root).', 'green');
        $this->write('Add it to Config\AuthIdentityProvider::$signingKeys (first entry = active key):');
        $this->write(sprintf("    ['kid' => '%s', 'alg' => '%s', 'privateKey' => '%s'],", $kid, $alg, $path));

        return 0;
    }

    /**
     * @return list<string>
     */
    private function list(string $value, string $separator): array
    {
        return array_values(array_filter(array_map(trim(...), explode($separator, $value)), static fn (string $item): bool => $item !== ''));
    }
}
