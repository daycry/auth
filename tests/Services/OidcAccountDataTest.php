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

namespace Tests\Services;

use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;

/**
 * Account erasure and data export cover the OpenID Connect provider grants.
 *
 * @internal
 */
final class OidcAccountDataTest extends DatabaseTestCase
{
    public function testAnonymizationErasesGrantsOfThatUserOnly(): void
    {
        $user   = fake(UserModel::class);
        $other  = fake(UserModel::class);
        $client = service('oidcClientRepository')->create('App', ['https://a.example.com/cb'])['client'];
        $tokens = service('oidcTokenRepository');

        foreach ([$user, $other] as $u) {
            service('oidcConsentRepository')->grant((int) $u->id, (int) $client->id, ['openid']);
            $tokens->createAuthorizationCode((int) $client->id, (int) $u->id, 'https://a.example.com/cb', ['openid'], null, null, null, [], 60);
            $tokens->createRefreshToken((int) $client->id, (int) $u->id, ['openid', 'offline_access'], null, [], 3600, 7200);
        }

        service('userAnonymizer')->anonymize($user);

        foreach (['oidc_consents', 'oidc_authorization_codes', 'oidc_refresh_tokens'] as $table) {
            $this->assertSame(0, $this->db->table($this->tables[$table])->where('user_id', $user->id)->countAllResults(), $table);
            $this->assertSame(1, $this->db->table($this->tables[$table])->where('user_id', $other->id)->countAllResults(), $table);
        }
    }

    public function testExportListsConnectedAppsWithoutSecrets(): void
    {
        $user    = fake(UserModel::class);
        $created = service('oidcClientRepository')->create('Partner App', ['https://a.example.com/cb']);
        service('oidcConsentRepository')->grant((int) $user->id, (int) $created['client']->id, ['openid', 'email']);
        service('oidcTokenRepository')->createRefreshToken((int) $created['client']->id, (int) $user->id, ['openid'], null, [], 3600, 7200);

        $export = service('userDataExporter')->export($user);

        $this->assertCount(1, $export['connected_apps']);
        $this->assertSame('Partner App', $export['connected_apps'][0]['name']);
        $this->assertSame($created['client']->client_id, $export['connected_apps'][0]['client_id']);
        $this->assertSame(['openid', 'email'], $export['connected_apps'][0]['scopes']);
        $this->assertStringNotContainsString((string) $created['secret'], (string) json_encode($export));
        $this->assertStringNotContainsString((string) $created['client']->secret_hash, (string) json_encode($export));
    }
}
