<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\System;

use ArrayObject;
use Clavia\Adapter\Secondary\System\AfterResponseTasks;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\RecordingLogger;
use ClaviaTest\Support\TestTenancy;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class AfterResponseTasksTest extends TestCase
{
    public function testTasksRunOnceInOrderAndAFailureDoesNotStopTheNext(): void
    {
        $logger = new RecordingLogger();
        $tasks = new AfterResponseTasks($logger, TestTenancy::scope());
        /** @var ArrayObject<int, string> $ran */
        $ran = new ArrayObject();

        $tasks->defer(static function () use ($ran): void {
            $ran->append('first');
        });
        $tasks->defer(static function (): void {
            throw new RuntimeException('The relying party exploded.');
        });
        $tasks->defer(static function () use ($ran, $tasks): void {
            $ran->append('third');
            $tasks->defer(static function () use ($ran): void {
                $ran->append('deferred meanwhile');
            });
        });
        self::assertSame([], $ran->getArrayCopy(), 'Nothing runs until asked.');

        $tasks->run();
        $tasks->run();

        self::assertSame(['first', 'third', 'deferred meanwhile'], $ran->getArrayCopy());
        self::assertTrue($logger->hasRecordContaining('The relying party exploded.'));
        self::assertSame(0, $tasks->count());
    }

    public function testATaskRunsInTheTenantItWasDeferredInAfterThatScopeEnded(): void
    {
        $scope = TestTenancy::scope();
        $tasks = new AfterResponseTasks(new RecordingLogger(), $scope);
        $acme = TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
        /** @var ArrayObject<int, string|null> $seen */
        $seen = new ArrayObject();
        $record = static function () use ($scope, $seen): void {
            $tenant = $scope->entered();
            $seen->append($tenant === null ? null : ($tenant->slug === null ? 'system' : $tenant->slug->value));
        };

        $defer = static function () use ($tasks, $record): void {
            $tasks->defer($record);
        };
        $scope->within($acme, $defer);
        $scope->within(TenantIdentity::system(), $defer);
        $tasks->defer($record);
        $tasks->run();

        self::assertSame(['acme', 'system', null], $seen->getArrayCopy());
        self::assertNull($scope->entered(), 'Each task leaves the scope as it found it.');
    }
}
