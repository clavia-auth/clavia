<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Cli;

use Clavia\Adapter\Primary\Cli\CreateTenantCommand;
use Clavia\Adapter\Primary\Cli\DeleteTenantCommand;
use Clavia\Adapter\Primary\Cli\ListTenantsCommand;
use Clavia\Domain\Tenancy\TenantIdentity;
use ClaviaTest\Support\HeldScope;
use ClaviaTest\Support\TenantLifecycle;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

/** `tenants:create`, `tenants:list` and `tenants:delete` (docs/design/multi-tenancy.md §6.3). */
final class TenantCommandsTest extends TestCase
{
    private TenantLifecycle $tenants;
    private HeldScope $held;

    #[\Override]
    protected function setUp(): void
    {
        $this->tenants = new TenantLifecycle();
        $this->held = HeldScope::enter($this->tenants->scope, TenantIdentity::system());
    }

    #[\Override]
    protected function tearDown(): void
    {
        $this->held->release();
    }

    public function testATenantIsMadeListedAndDeleted(): void
    {
        $create = new CommandTester(new CreateTenantCommand($this->tenants->create));
        self::assertSame(Command::SUCCESS, $create->execute([
            'slug' => 'globex',
            'name' => 'Globex',
            '--administrator' => 'grace@globex.example',
        ]));
        $made = $create->getDisplay(true);
        self::assertStringContainsString('Tenant globex made: https://auth.globex.clavia.test', $made);
        self::assertStringContainsString('auth.globex.clavia.test, management.globex.clavia.test', $made);
        self::assertMatchesRegularExpression('/client secret +\S{43}  \(shown this once\)/', $made);
        self::assertStringContainsString('invitation       sent', $made);

        $list = new CommandTester(new ListTenantsCommand($this->tenants->read));
        self::assertSame(Command::SUCCESS, $list->execute([]));
        self::assertStringContainsString('globex', $list->getDisplay(true));
        self::assertStringContainsString('(system)', $list->getDisplay(true));

        $delete = new CommandTester(new DeleteTenantCommand($this->tenants->delete, $this->tenants->read));
        self::assertSame(64, $delete->execute(['slug' => 'globex']), 'Nothing without --confirm.');
        self::assertNotNull($this->tenants->read->bySlug('globex'));
        self::assertSame(Command::SUCCESS, $delete->execute(['slug' => 'globex', '--confirm' => true]));
        self::assertNull($this->tenants->read->bySlug('globex'));
        self::assertSame(64, $delete->execute(['slug' => 'globex', '--confirm' => true]), 'Gone.');
    }

    public function testASlugRefusedIsSaidWithoutATrace(): void
    {
        $create = new CommandTester(new CreateTenantCommand($this->tenants->create));

        self::assertSame(65, $create->execute(['slug' => 'management', 'name' => 'Reserved']));
        self::assertStringContainsString('reserved', $create->getDisplay(true));
        $create->execute(['slug' => 'globex', 'name' => 'Globex']);
        self::assertSame(65, $create->execute(['slug' => 'globex', 'name' => 'Again']));
    }

    public function testAnotherTenantsConsoleManagesNoTenant(): void
    {
        $globex = ($this->tenants->create)('globex', 'Globex', null, '127.0.0.1');
        $commands = [
            [new CreateTenantCommand($this->tenants->create), ['slug' => 'initech', 'name' => 'Initech']],
            [new ListTenantsCommand($this->tenants->read), []],
            [
                new DeleteTenantCommand($this->tenants->delete, $this->tenants->read),
                ['slug' => 'globex', '--confirm' => true],
            ],
        ];

        foreach ($commands as [$command, $input]) {
            $tester = new CommandTester($command);
            $exit = $this->tenants->scope->within(
                $globex->tenant->identity(),
                static fn (): int => $tester->execute($input),
            );
            self::assertSame(64, $exit, (string) $command->getName());
            self::assertStringContainsString('without --tenant', $tester->getDisplay(true));
        }
        self::assertNotNull($this->tenants->read->bySlug('globex'));
    }
}
