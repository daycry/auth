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

use CodeIgniter\Config\Factories;
use Daycry\Auth\Authentication\Services\DeviceSessionRecorder;
use Daycry\Auth\Models\DeviceSessionModel;
use Tests\Support\DatabaseTestCase;
use Tests\Support\FakeUser;

/**
 * @internal
 */
final class DeviceSessionRecorderTest extends DatabaseTestCase
{
    use FakeUser;

    private DeviceSessionRecorder $recorder;

    protected function setUp(): void
    {
        parent::setUp();

        $this->setUpFakeUser();

        $this->recorder = new DeviceSessionRecorder();
    }

    public function testRecordSessionSkipsWithoutActiveSession(): void
    {
        // Without a real PHP session, session_id() returns '' — so no record is created
        $this->recorder->recordSession($this->user, '127.0.0.1');

        /** @var DeviceSessionModel $model */
        $model = model(DeviceSessionModel::class);

        $sessions = $model->getActiveForUser($this->user);
        $this->assertCount(0, $sessions);
    }

    public function testTerminateCurrentSessionSkipsWithoutActiveSession(): void
    {
        $this->expectNotToPerformAssertions();

        // Should not throw when there is no active PHP session
        $this->recorder->terminateCurrentSession();
    }

    public function testRecordSessionCreatesRecord(): void
    {
        // Manually create a device session to test the model interaction
        // (we can't start a real PHP session in PHPUnit)
        /** @var DeviceSessionModel $model */
        $model = model(DeviceSessionModel::class);

        $session = $model->createSession($this->user, 'test-session-id', '192.168.1.1', 'PHPUnit Test Agent');

        $this->assertSame((string) $this->user->id, (string) $session->user_id);
        $this->assertSame('test-session-id', $session->session_id);
        $this->assertSame('192.168.1.1', $session->ip_address);

        // Verify it appears in active sessions
        $active = $model->getActiveForUser($this->user);
        $this->assertCount(1, $active);
    }

    public function testRecordSessionSurvivesReplicaLagAndSwallowsInsertFailure(): void
    {
        $startedHere = false;

        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
            $startedHere = true;
        }

        $sid = session_id();

        try {
            $this->assertNotSame('', $sid, 'A native session id is required for this test.');

            // 1) The read-back misses the row (replica lag): still recorded.
            Factories::injectMock('models', DeviceSessionModel::class, new class () extends DeviceSessionModel {
                public function find($id = null)
                {
                    return null;
                }
            });

            $this->recorder->recordSession($this->user, '10.0.0.7');

            $this->seeInDatabase($this->tables['device_sessions'], [
                'user_id'    => $this->user->id,
                'session_id' => $sid,
            ]);

            // 2) The insert fails outright: the error is logged, never thrown,
            // because device tracking must not break the login.
            Factories::injectMock('models', DeviceSessionModel::class, new class () extends DeviceSessionModel {
                public function insert($row = null, bool $returnID = true)
                {
                    return false;
                }
            });

            $this->recorder->recordSession($this->user, '10.0.0.8');

            $this->assertLogContains('error', 'DeviceSessionRecorder::recordSession failed: Insert into');
        } finally {
            Factories::reset('models');

            if ($startedHere) {
                @session_destroy();
            }
        }
    }

    public function testTerminateCurrentSessionDeletesRecord(): void
    {
        /** @var DeviceSessionModel $model */
        $model = model(DeviceSessionModel::class);

        // Create a session first
        $model->createSession($this->user, 'terminate-test-session', '10.0.0.1', 'PHPUnit');

        // Terminate it directly via model (since we can't set session_id())
        $model->terminateSession('terminate-test-session');

        $active = $model->getActiveForUser($this->user);
        $this->assertCount(0, $active);
    }
}
