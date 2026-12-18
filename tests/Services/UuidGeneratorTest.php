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

use Daycry\Auth\Services\UuidGenerator;
use Michalsn\CodeIgniterUuid\Uuid;
use Tests\Support\TestCase;

/**
 * @internal
 */
final class UuidGeneratorTest extends TestCase
{
    private const UUID_V7 = '/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/';

    public function testUsesTheUuidServiceWhenAvailable(): void
    {
        $this->assertMatchesRegularExpression(self::UUID_V7, UuidGenerator::uuid7());
    }

    public function testFallsBackWhenModuleDiscoveryLeftTheServiceOut(): void
    {
        $generator = new class () extends UuidGenerator {
            protected static function resolveService(): ?Uuid
            {
                return null;
            }
        };

        $first  = $generator::uuid7();
        $second = $generator::uuid7();

        $this->assertMatchesRegularExpression(self::UUID_V7, $first);
        $this->assertNotSame($first, $second);
    }
}
