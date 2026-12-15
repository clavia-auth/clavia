<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Primary\Cli\TenantConsole;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbTenantRepository;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Symfony\Component\Console\Application as ConsoleApplication;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\ApplicationTester;

/**
 * Every request and every command runs in one tenant's scope (docs/design/multi-tenancy.md §5.1,
 * §5.2): the tenant its host or `--tenant` names, and a host no tenant has is `404`.
 */
final class TenantsTest extends AcceptanceTestCase
{
    public function testAHostNoTenantHasIsABare404BeforeRouting(): void
    {
        foreach (['auth.attacker.example', 'auth.globex.clavia.test', 'api.clavia.test', 'clavia.test'] as $host) {
            foreach (['/healthz', '/.well-known/openid-configuration', '/no-such-route'] as $path) {
                $response = $this->request(
                    RequestMethodInterface::METHOD_GET,
                    $path,
                    ['Accept' => 'text/html'],
                    $host,
                );

                self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $response->getStatusCode(), $host . $path);
                self::assertSame('', (string) $response->getBody(), 'Nothing describes why.');
                self::assertSame('', $response->getHeaderLine('Content-Type'));
                self::assertSame([], $response->getHeader('Set-Cookie'));
            }
        }
    }

    public function testTheInstancesHostsServeAsTheyDidAndAPortChangesNothing(): void
    {
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->get('/.well-known/openid-configuration')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->request(RequestMethodInterface::METHOD_GET, '/healthz', [], self::MANAGEMENT_HOST)->getStatusCode(),
        );
        $withAPort = $this->request(RequestMethodInterface::METHOD_GET, '/healthz', [], self::AUTH_HOST . ':8443');
        self::assertSame(StatusCodeInterface::STATUS_OK, $withAPort->getStatusCode());
    }

    public function testATenantsHostsAreServed(): void
    {
        $this->aTenant('acme');

        foreach (['auth.acme.clavia.test', 'management.acme.clavia.test'] as $host) {
            self::assertSame(
                StatusCodeInterface::STATUS_OK,
                $this->request(RequestMethodInterface::METHOD_GET, '/healthz', [], $host)->getStatusCode(),
                $host,
            );
        }
    }

    public function testTheInternalListenerServesTheInstanceWhateverHostAProbeUses(): void
    {
        $response = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/healthz',
            [],
            '10.0.0.5',
            serverParams: ['CLAVIA_LISTENER' => 'internal'],
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
    }

    public function testACommandRunsInTheSystemTenantOrTheOneItsOptionNames(): void
    {
        $acme = $this->aTenant('acme');
        $console = $this->console();

        self::assertSame(0, $console->run(['command' => 'probe:tenant']));
        self::assertSame('system', trim($console->getDisplay()));

        self::assertSame(0, $console->run(['command' => 'probe:tenant', '--tenant' => 'acme']));
        self::assertSame($acme->id->value, trim($console->getDisplay()));

        $unknown = ['command' => 'probe:tenant', '--tenant' => 'globex'];
        self::assertSame(64, $console->run($unknown, ['capture_stderr_separately' => true]));
        self::assertStringContainsString('No tenant has that slug.', $console->getErrorOutput());
        self::assertSame('', $console->getDisplay(), 'The command did not run.');
    }

    private function aTenant(string $slug): Tenant
    {
        $tenant = Tenant::create(
            TenantSlug::fromString($slug),
            TenantName::fromString(ucfirst($slug)),
            new FrozenClock(),
            new SeededRandomSource(479),
        );
        new PhpDbTenantRepository(TestStorage::database())->add($tenant);

        return $tenant;
    }

    /** The console, with one more command that prints the tenant it runs in. */
    private function console(): ApplicationTester
    {
        /** @var ConsoleApplication $console */
        $console = $this->container()->get(ConsoleApplication::class);
        self::assertInstanceOf(TenantConsole::class, $console);
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        $console->setAutoExit(false);
        $console->addCommand(new class ($scope) extends Command {
            public function __construct(private readonly TenantScope $scope)
            {
                parent::__construct('probe:tenant');
            }

            #[\Override]
            protected function execute(InputInterface $input, OutputInterface $output): int
            {
                $tenant = $this->scope->current();
                $output->writeln($tenant->isSystem() ? 'system' : $tenant->id->value);

                return Command::SUCCESS;
            }
        });

        return new ApplicationTester($console);
    }
}
