<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Tenancy;

use Clavia\Application\Tenancy\EveryTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryTenantRepository;
use ClaviaTest\Support\Fake\InMemoryTenantRotation;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\HeldScope;
use ClaviaTest\Support\TestTenancy;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/** docs/design/multi-tenancy.md §5.2: a worker's run takes every tenant in turn, each in its own scope. */
final class EveryTenantTest extends TestCase
{
    private const string WORKER = 'webhooks:deliver';

    private FrozenClock $clock;
    private InMemoryTenantRepository $tenants;
    private InMemoryTenantRotation $rotation;
    private TenantScope $scope;
    private EveryTenant $everyTenant;
    private HeldScope $held;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->tenants = new InMemoryTenantRepository();
        $this->rotation = new InMemoryTenantRotation();
        $this->scope = TestTenancy::scope();
        $this->everyTenant = new EveryTenant($this->tenants, $this->scope, $this->rotation, $this->clock);
        foreach (['acme', 'globex', 'initech'] as $seed => $slug) {
            $this->tenants->add(Tenant::create(
                TenantSlug::fromString($slug),
                TenantName::fromString(ucfirst($slug)),
                $this->clock,
                new SeededRandomSource($seed + 489),
            ));
        }
        // As the console runs a worker: from the system tenant's scope.
        $this->held = HeldScope::enter($this->scope, TenantIdentity::system());
    }

    #[\Override]
    protected function tearDown(): void
    {
        $this->held->release();
    }

    public function testEveryTenantIsServedInItsOwnScopeByIdWithTheRunsDeadline(): void
    {
        $deadlines = [];
        $served = $this->everyTenant->serve(self::WORKER, 50, function (DateTimeImmutable $until) use (&$deadlines) {
            $deadlines[] = $until;

            return $this->scope->current()->id->value;
        });

        self::assertSame($this->ids(), $served->results, 'Each in its own scope, by id.');
        self::assertSame([], $served->failures);
        self::assertSame(0, $served->notReached);
        self::assertEquals(array_fill(0, 4, $this->clock->now()->modify('+50 seconds')), $deadlines);
        self::assertTrue($this->scope->current()->isSystem(), 'The run ends in the scope it began in.');
    }

    public function testAFailureInOneTenantLeavesTheOthersServed(): void
    {
        $failing = $this->ids()[1];

        $served = $this->everyTenant->serve(self::WORKER, 50, function () use ($failing): string {
            $tenant = $this->scope->current()->id->value;
            if ($tenant === $failing) {
                throw new RuntimeException('The database refused a row.');
            }

            return $tenant;
        });

        self::assertSame(array_values(array_diff($this->ids(), [$failing])), $served->results);
        self::assertCount(1, $served->failures);
        self::assertSame($failing, $served->failures[0]->tenant->id->value);
        self::assertSame('The database refused a row.', $served->failures[0]->failure->getMessage());
    }

    public function testARunOutOfTimeStartsTheNextWhereItStopped(): void
    {
        $ids = $this->ids();
        $slow = function (): string {
            $this->clock->advance(30);

            return $this->scope->current()->id->value;
        };

        $first = $this->everyTenant->serve(self::WORKER, 50, $slow);
        self::assertSame([$ids[0], $ids[1]], $first->results, 'The third is reached past the deadline.');
        self::assertSame(2, $first->notReached);

        $second = $this->everyTenant->serve(self::WORKER, 50, $slow);
        self::assertSame([$ids[2], $ids[3]], $second->results, 'Those left out go first.');

        $third = $this->everyTenant->serve('jobs:run', 50, $slow);
        self::assertSame([$ids[0], $ids[1]], $third->results, 'Each worker has its own place.');
    }

    public function testEachTenantGoesFirstInTurnAndAGoneOneIsSkipped(): void
    {
        $ids = $this->ids();
        $here = fn (): string => $this->scope->current()->id->value;

        self::assertSame($ids, $this->everyTenant->serve(self::WORKER, 50, $here)->results);
        self::assertSame(
            [$ids[1], $ids[2], $ids[3], $ids[0]],
            $this->everyTenant->serve(self::WORKER, 50, $here)->results,
        );

        $this->tenants->delete(TenantId::fromString($ids[2]));
        self::assertSame(
            [$ids[3], $ids[0], $ids[1]],
            $this->everyTenant->serve(self::WORKER, 50, $here)->results,
            'The run starts at the next one by id.',
        );
    }

    /** @return list<string> Every tenant's id, in order. */
    private function ids(): array
    {
        return array_map(
            static fn (TenantIdentity $tenant): string => $tenant->id->value,
            $this->tenants->identities(),
        );
    }
}
