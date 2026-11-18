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

use CodeIgniter\Config\Factories;
use CodeIgniter\I18n\Time;
use Config\Encryption;
use Daycry\Auth\Commands\AuditCommand;
use Daycry\Auth\Commands\PurgeCommand;
use Daycry\Auth\Services\AuditHashChain;
use Daycry\Auth\Services\AuditLogger;
use Daycry\Auth\Test\MockInputOutput;
use Tests\Support\DatabaseTestCase;

/**
 * T-09: tamper-evident (hash-chained) audit log.
 *
 * @internal
 */
final class AuditHashChainTest extends DatabaseTestCase
{
    private MockInputOutput $io;

    protected function setUp(): void
    {
        parent::setUp();

        $this->io = new MockInputOutput();
        $this->io->setInputs([]);
        AuditCommand::setInputOutput($this->io);
        PurgeCommand::setInputOutput($this->io);
    }

    protected function tearDown(): void
    {
        Time::setTestNow();
        AuditCommand::resetInputOutput();
        PurgeCommand::resetInputOutput();

        parent::tearDown();
    }

    private function enable(): void
    {
        setting('AuthSecurity.auditHashChain', true);
    }

    private function record(int $count, string $prefix = 'event'): void
    {
        $logger = new AuditLogger();

        for ($i = 1; $i <= $count; $i++) {
            $logger->record($prefix . '.' . $i, $i, ['n' => $i]);
        }
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function rows(): array
    {
        return $this->db->table($this->tables['audit_logs'])->orderBy('id')->get()->getResultArray();
    }

    private function verifyExitCode(string ...$params): int
    {
        $command = new AuditCommand(service('logger'), service('commands'));
        $args    = ['verify'];

        foreach ($params as $param) {
            [$name, $value] = explode('=', $param, 2);
            $args[$name]    = $value;
        }

        return $command->run($args);
    }

    public function testDisabledChainLeavesColumnsUntouched(): void
    {
        $this->record(2);

        foreach ($this->rows() as $row) {
            $this->assertNull($row['prev_hash']);
            $this->assertNull($row['entry_hash']);
        }
        $head = $this->db->table($this->tables['audit_chain'])->get()->getRowArray();
        $this->assertNull($head['last_hash']);
    }

    public function testIntactChainVerifies(): void
    {
        $this->enable();
        $this->record(3);

        $rows = $this->rows();
        $this->assertNull($rows[0]['prev_hash']);
        $this->assertSame($rows[0]['entry_hash'], $rows[1]['prev_hash']);
        $this->assertSame($rows[1]['entry_hash'], $rows[2]['prev_hash']);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $rows[2]['entry_hash']);

        $report = (new AuditHashChain())->verify();
        $this->assertTrue($report->isIntact(), (string) $report->reason);
        $this->assertSame(3, $report->checked);
        $this->assertNull($report->anchor);

        $this->assertSame(0, $this->verifyExitCode());
        $this->assertStringContainsString('intact', $this->io->getOutputs());
    }

    public function testEditedRowIsDetected(): void
    {
        $this->enable();
        $this->record(3);
        $rows = $this->rows();
        $this->db->table($this->tables['audit_logs'])->where('id', $rows[1]['id'])->update(['metadata' => '{"n":99}']);

        $report = (new AuditHashChain())->verify();
        $this->assertFalse($report->isIntact());
        $this->assertSame((int) $rows[1]['id'], $report->brokenId);
        $this->assertStringContainsString('edited', (string) $report->reason);

        $this->assertSame(1, $this->verifyExitCode());
        $this->assertStringContainsString('#' . $rows[1]['id'], $this->io->getOutputs());
    }

    public function testDeletedRowIsDetected(): void
    {
        $this->enable();
        $this->record(3);
        $rows = $this->rows();
        $this->db->table($this->tables['audit_logs'])->where('id', $rows[1]['id'])->delete();

        $report = (new AuditHashChain())->verify();
        $this->assertSame((int) $rows[2]['id'], $report->brokenId);
        $this->assertStringContainsString('prev_hash', (string) $report->reason);
    }

    public function testDeletedNewestRowIsDetectedThroughTheHead(): void
    {
        $this->enable();
        $this->record(3);
        $rows = $this->rows();
        $this->db->table($this->tables['audit_logs'])->where('id', $rows[2]['id'])->delete();

        $report = (new AuditHashChain())->verify();
        $this->assertFalse($report->isIntact());
        $this->assertSame((int) $rows[2]['id'], $report->brokenId);
    }

    public function testReorderedRowsAreDetected(): void
    {
        $this->enable();
        $this->record(3);
        $rows  = $this->rows();
        $table = $this->db->table($this->tables['audit_logs']);
        $swap  = static fn (array $row): array => array_diff_key($row, ['id' => true]);
        $table->where('id', $rows[1]['id'])->update($swap($rows[2]));
        $this->db->table($this->tables['audit_logs'])->where('id', $rows[2]['id'])->update($swap($rows[1]));

        $report = (new AuditHashChain())->verify();
        $this->assertSame((int) $rows[1]['id'], $report->brokenId);
    }

    public function testRowInsertedOutsideTheChainIsDetected(): void
    {
        $this->enable();
        $this->record(2);
        $this->db->table($this->tables['audit_logs'])->insert(['event_type' => 'forged', 'created_at' => Time::now()->format('Y-m-d H:i:s')]);
        $this->record(1, 'later');

        $report = (new AuditHashChain())->verify();
        $this->assertFalse($report->isIntact());
        $this->assertStringContainsString('no hash', (string) $report->reason);
    }

    public function testRowsBeforeTheChainStartedAreSkipped(): void
    {
        $this->record(2, 'legacy');
        $this->enable();
        $this->record(2);

        $report = (new AuditHashChain())->verify();
        $this->assertTrue($report->isIntact(), (string) $report->reason);
        $this->assertSame(2, $report->legacy);
        $this->assertSame(2, $report->checked);
    }

    public function testPurgeKeepsTheChainVerifiableAndPrintsTheAnchor(): void
    {
        $this->enable();
        setting('AuthSecurity.auditRetentionDays', 30);
        Time::setTestNow(Time::now()->subDays(60));
        $this->record(3, 'old');
        Time::setTestNow();
        $this->record(2, 'new');
        $rows = $this->rows();

        command('auth:purge');

        $remaining = $this->rows();
        $this->assertCount(2, $remaining);
        $this->assertSame($rows[3]['id'], $remaining[0]['id']);
        $this->assertStringContainsString((string) $rows[2]['entry_hash'], $this->io->getOutputs());

        $report = (new AuditHashChain())->verify();
        $this->assertTrue($report->isIntact(), (string) $report->reason);
        $this->assertSame($rows[2]['entry_hash'], $report->anchor);

        $this->assertSame(0, $this->verifyExitCode('anchor=' . $rows[2]['entry_hash']));
        $this->assertSame(1, $this->verifyExitCode('anchor=' . str_repeat('0', 64)));
    }

    public function testPurgeAlwaysKeepsTheNewestChainedRow(): void
    {
        $this->enable();
        setting('AuthSecurity.auditRetentionDays', 30);
        Time::setTestNow(Time::now()->subDays(60));
        $this->record(3, 'old');
        Time::setTestNow();

        command('auth:purge');

        $this->assertCount(1, $this->rows());
        $this->assertTrue((new AuditHashChain())->verify()->isIntact());
    }

    public function testVerifyFromAnIdUsesItsPrevHashAsAnchor(): void
    {
        $this->enable();
        $this->record(4);
        $rows = $this->rows();

        $report = (new AuditHashChain())->verify((int) $rows[2]['id']);
        $this->assertTrue($report->isIntact(), (string) $report->reason);
        $this->assertSame(2, $report->checked);
        $this->assertSame($rows[1]['entry_hash'], $report->anchor);
        $this->assertSame(0, $this->verifyExitCode('from=' . $rows[2]['id']));
    }

    public function testChangingTheEncryptionKeyBreaksVerificationUnlessListedAsPrevious(): void
    {
        $this->enable();
        $this->record(2);

        $config      = config('Encryption');
        $old         = $config->key;
        $config->key = str_repeat("\x07", 32);
        Factories::injectMock('config', 'Encryption', $config);
        $this->assertFalse((new AuditHashChain())->verify()->isIntact());

        $config->previousKeys = [$old];
        Factories::injectMock('config', 'Encryption', $config);
        $this->record(1, 'rotated');
        $this->assertTrue((new AuditHashChain())->verify()->isIntact());
    }

    public function testMissingEncryptionKeyFailsVerificationLoudly(): void
    {
        $this->enable();
        $this->record(1);
        /** @var Encryption $config */
        $config      = config('Encryption');
        $config->key = '';
        Factories::injectMock('config', 'Encryption', $config);

        $this->assertSame(1, $this->verifyExitCode());
        $this->assertStringContainsString('Encryption', $this->io->getOutputs());
    }

    public function testRowIsKeptUnchainedWhenNoKeyIsAvailable(): void
    {
        $this->enable();
        $this->record(1);
        /** @var Encryption $config */
        $config      = config('Encryption');
        $config->key = '';
        Factories::injectMock('config', 'Encryption', $config);
        $this->record(1, 'nokey');

        $rows = $this->rows();
        $this->assertCount(2, $rows);
        $this->assertNull($rows[1]['entry_hash']);
    }

    public function testHashCoversEveryImmutableColumnCanonically(): void
    {
        $chain = new AuditHashChain();
        $row   = ['user_id' => '5', 'actor_id' => 5, 'event_type' => 'x', 'ip_address' => null, 'user_agent' => null, 'metadata' => null, 'created_at' => '2026-11-18 10:00:00.000'];
        $same  = ['user_id' => 5, 'actor_id' => '5', 'event_type' => 'x', 'created_at' => '2026-11-18T10:00:00'];
        $this->assertSame($chain->computeHash(null, $row, 'k'), $chain->computeHash(null, $same, 'k'));

        foreach (AuditHashChain::COLUMNS as $column) {
            $changed          = $row;
            $changed[$column] = $column === 'created_at' ? '2026-11-18 10:00:01' : '7';
            $this->assertNotSame($chain->computeHash(null, $row, 'k'), $chain->computeHash(null, $changed, 'k'), $column);
        }
        $this->assertNotSame($chain->computeHash(null, $row, 'k'), $chain->computeHash(str_repeat('a', 64), $row, 'k'));
    }
}
