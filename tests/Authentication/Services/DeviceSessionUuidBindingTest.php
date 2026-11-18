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

namespace Tests\Authentication\Services;

use Daycry\Auth\Authentication\Services\DeviceSessionRecorder;
use Daycry\Auth\Models\DeviceSessionModel;
use Tests\Support\DatabaseTestCase;
use Tests\Support\FakeUser;

/**
 * A revoked device session must stay revoked after the PHP session id is
 * regenerated (CodeIgniter rotates it every `Session::$timeToUpdate`).
 *
 * @internal
 */
final class DeviceSessionUuidBindingTest extends DatabaseTestCase
{
    use FakeUser;

    protected function setUp(): void
    {
        parent::setUp();

        $this->setUpFakeUser();
    }

    private function recorder(string $sessionId): DeviceSessionRecorder
    {
        return new class ($sessionId) extends DeviceSessionRecorder {
            public function __construct(public string $sessionId)
            {
            }

            protected function currentSessionId(): string
            {
                return $this->sessionId;
            }
        };
    }

    public function testRevocationSurvivesSessionIdRegeneration(): void
    {
        $recorder = $this->recorder('original-id');
        $recorder->recordSession($this->user, '127.0.0.1');
        $uuid = session(DeviceSessionRecorder::SESSION_KEY);
        $this->assertIsString($uuid);

        // CodeIgniter regenerated the id; the row still names the old one.
        $recorder->sessionId = 'regenerated-id';
        $this->assertTrue($recorder->isCurrentSessionActive());

        model(DeviceSessionModel::class)->terminateSessionsByIds(['original-id']);
        $this->assertFalse($recorder->isCurrentSessionActive());
    }

    public function testPurgedRowCountsAsTerminated(): void
    {
        $recorder = $this->recorder('id-1');
        $recorder->recordSession($this->user, '127.0.0.1');
        model(DeviceSessionModel::class)->where('uuid', session(DeviceSessionRecorder::SESSION_KEY))->delete();

        $this->assertFalse($recorder->isCurrentSessionActive());
    }

    public function testTerminateCurrentSessionUsesTheBinding(): void
    {
        $recorder = $this->recorder('id-a');
        $recorder->recordSession($this->user, '127.0.0.1');
        $recorder->sessionId = 'id-b';
        $recorder->terminateCurrentSession();

        $this->assertCount(0, model(DeviceSessionModel::class)->getActiveForUser($this->user));
    }

    public function testUnboundSessionsFallBackToTheSessionId(): void
    {
        model(DeviceSessionModel::class)->createSession($this->user, 'legacy-id', '127.0.0.1');
        $recorder = $this->recorder('legacy-id');

        $this->assertTrue($recorder->isCurrentSessionActive());
        model(DeviceSessionModel::class)->terminateSession('legacy-id');
        $this->assertFalse($recorder->isCurrentSessionActive());
    }
}
