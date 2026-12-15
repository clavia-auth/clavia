<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Cli;

use Clavia\Adapter\Primary\Cli\TenantConsole;
use Clavia\Adapter\Primary\Cli\TenantWorker;
use Clavia\Application\Tenancy\EveryTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryTenantRepository;
use ClaviaTest\Support\Fake\InMemoryTenantRotation;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\HeldScope;
use ClaviaTest\Support\RecordingLogger;
use ClaviaTest\Support\TestTenancy;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Input\InputDefinition;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\BufferedOutput;

/** docs/design/multi-tenancy.md §5.2: how a worker command reaches the tenants, and says what failed where. */
final class TenantWorkerTest extends TestCase
{
    private TenantScope $scope;
    private RecordingLogger $logger;
    private TenantWorker $worker;
    private Tenant $globex;
    private HeldScope $held;

    #[\Override]
    protected function setUp(): void
    {
        $this->scope = TestTenancy::scope();
        $this->logger = new RecordingLogger();
        $tenants = new InMemoryTenantRepository();
        $clock = new FrozenClock();
        $this->globex = Tenant::create(
            TenantSlug::fromString('globex'),
            TenantName::fromString('Globex'),
            $clock,
            new SeededRandomSource(489),
        );
        $tenants->add($this->globex);
        $this->worker = new TenantWorker(
            new EveryTenant($tenants, $this->scope, new InMemoryTenantRotation(), $clock),
            $this->logger,
        );
        $this->held = HeldScope::enter($this->scope, TenantIdentity::system());
    }

    #[\Override]
    protected function tearDown(): void
    {
        $this->held->release();
    }

    public function testAFailureIsLoggedByTenantAndTheOthersServed(): void
    {
        $output = new BufferedOutput();
        $failing = $this->globex->id->value;

        $served = $this->worker->run('jobs:run', 50, self::input(null), $output, function () use ($failing): string {
            $tenant = $this->scope->current()->id->value;
            if ($tenant === $failing) {
                throw new RuntimeException('Connection reset.');
            }

            return $tenant;
        });

        self::assertSame([TenantIdentity::system()->id->value], $served->results);
        self::assertCount(1, $this->logger->records);
        $record = $this->logger->records[0];
        self::assertSame('error', $record['level']);
        self::assertSame(['worker' => 'jobs:run', 'tenant' => $failing], array_intersect_key(
            $record['context'],
            ['worker' => true, 'tenant' => true],
        ));
        self::assertInstanceOf(RuntimeException::class, $record['context']['exception'] ?? null);
        $said = $output->fetch();
        self::assertStringContainsString('Failed in tenant ' . $failing, $said);
        self::assertStringNotContainsString('Connection reset', $said, 'What was thrown is for the log.');
    }

    public function testTheTenantTheOptionNamesIsServedAloneWithTheWorkersOwnBudget(): void
    {
        $deadlines = [];

        $served = $this->worker->run(
            'jobs:run',
            50,
            self::input('globex'),
            new BufferedOutput(),
            static function (?DateTimeImmutable $until) use (&$deadlines): string {
                $deadlines[] = $until;

                return 'served';
            },
        );

        self::assertSame(['served'], $served->results, 'Once, in the scope the console entered.');
        self::assertSame([null], $deadlines);
    }

    private static function input(?string $tenant): ArrayInput
    {
        return new ArrayInput(
            $tenant === null ? [] : ['--' . TenantConsole::OPTION => $tenant],
            new InputDefinition([new InputOption(TenantConsole::OPTION, null, InputOption::VALUE_REQUIRED)]),
        );
    }
}
