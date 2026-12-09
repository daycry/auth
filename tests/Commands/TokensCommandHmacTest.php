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

namespace Tests\Commands;

use Daycry\Auth\Commands\TokensCommand;
use Daycry\Auth\Entities\AccessToken;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\DatabaseTestCase;

/**
 * `auth:tokens revoke --type=hmac`.
 *
 * @internal
 */
final class TokensCommandHmacTest extends DatabaseTestCase
{
    protected function tearDown(): void
    {
        parent::tearDown();

        TokensCommand::resetInputOutput();
    }

    public function testRevokesHmacKeysOnlyWhenRequested(): void
    {
        $user = fake(UserModel::class);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => 'hmac@example.com', 'password' => 'secret123']);
        $user->generateHmacToken('ci');
        $access = $user->generateAccessToken('api');

        $io = new MockInputOutput();
        TokensCommand::setInputOutput($io);
        command('auth:tokens revoke -e hmac@example.com --type hmac');

        $this->assertStringContainsString('Revoked all HMAC keys', $io->getOutputs());
        $this->assertSame([], $user->hmacTokens());
        $this->assertInstanceOf(AccessToken::class, $user->getAccessToken($access->raw_token));
    }

    public function testAllIncludesHmacKeys(): void
    {
        $user = fake(UserModel::class);
        model(UserIdentityModel::class)->createEmailIdentity($user, ['email' => 'all@example.com', 'password' => 'secret123']);
        $user->generateHmacToken('ci');

        TokensCommand::setInputOutput(new MockInputOutput());
        command('auth:tokens revoke -e all@example.com');

        $this->assertSame([], $user->hmacTokens());
    }
}
