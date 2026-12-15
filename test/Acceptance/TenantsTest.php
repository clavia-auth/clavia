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
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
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
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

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

    /** §6.2, slice 2: a tenant is its own OpenID provider, its issuer derived from its slug. */
    public function testATenantGetsItsOwnDiscoveryAndIssuer(): void
    {
        $this->aTenant('acme');

        foreach (['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server'] as $path) {
            $acme = $this->request(RequestMethodInterface::METHOD_GET, $path, [], 'auth.acme.clavia.test');
            self::assertSame(StatusCodeInterface::STATUS_OK, $acme->getStatusCode(), $path);
            $document = self::json($acme);
            self::assertSame('https://auth.acme.clavia.test', $document['issuer'], $path);
            foreach (array_keys($document) as $member) {
                if ($member !== 'issuer' && is_string($document[$member]) && str_contains($document[$member], '://')) {
                    $url = $document[$member];
                    self::assertStringStartsWith('https://auth.acme.clavia.test/', $url, (string) $member);
                }
            }

            self::assertSame('https://auth.clavia.test', self::json($this->get($path))['issuer'], 'Unchanged.');
        }
    }

    /** §2, §9 slice 7: each tenant signs with keys of its own, and publishes those alone. */
    public function testEachTenantPublishesItsOwnKeys(): void
    {
        $acme = $this->aTenant('acme')->identity();
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        /** @var GenerateSigningKey $generate */
        $generate = $this->container()->get(GenerateSigningKey::class);
        $scope->within($acme, static fn (): mixed => $generate());

        $kids = fn (string $host): array => array_column(
            (array) self::json($this->get('/oidc/jwks.json', host: $host))['keys'],
            'kid',
        );
        $system = $kids(self::AUTH_HOST);
        $acmes = $kids('auth.acme.clavia.test');

        self::assertNotSame([], $acmes);
        self::assertSame([], array_values(array_intersect($system, $acmes)), 'No key is both tenants\'.');
        // What signs the system tenant's ID tokens is not among the keys acme's relying parties verify with.
        /** @var TokenSigner $signer */
        $signer = $this->container()->get(TokenSigner::class);
        self::assertNotContains($this->inSystemTenant($signer->activeKey(...))->kid, $acmes);
    }

    /** §5.1 step 4: PHP keeps the machine planes off the sign-in origin, whatever Caddy routes. */
    public function testTheMachinePlanesAnswerOnTheManagementHostAlone(): void
    {
        $this->boot(['CLAVIA_FGA_URL' => 'http://openfga.invalid:8080', 'CLAVIA_FGA_API_KEY' => str_repeat('k', 16)]);
        $this->aTenant('acme');
        $planes = [
            [RequestMethodInterface::METHOD_GET, '/api/v1/users'],
            [RequestMethodInterface::METHOD_GET, '/scim/v2/Users'],
            [RequestMethodInterface::METHOD_POST, '/access/v1/evaluation'],
        ];

        foreach (['auth.clavia.test', 'auth.acme.clavia.test'] as $host) {
            foreach ($planes as [$method, $path]) {
                $response = $this->request($method, $path, ['Authorization' => 'Bearer x'], $host);

                self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $response->getStatusCode(), $host . $path);
                self::assertSame('', (string) $response->getBody(), 'A bare 404, as Caddy answers.');
                self::assertSame('', $response->getHeaderLine('WWW-Authenticate'), 'Nothing was asked of the token.');
            }
        }
        foreach ($planes as [$method, $path]) {
            $response = $this->request($method, $path, [], self::MANAGEMENT_HOST);
            self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $response->getStatusCode(), $path);
        }
    }

    /** §7 rule 6: a tenant's Management API is its own audience, so another tenant's token is refused. */
    public function testATenantsManagementApiNamesItselfAndRefusesTheSystemTenantsToken(): void
    {
        $this->aTenant('acme');
        $systemToken = $this->adminToken();

        $challenge = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            [],
            'management.acme.clavia.test',
        );
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $challenge->getStatusCode());
        self::assertSame(
            'Bearer realm="https://management.acme.clavia.test/api/v1/"',
            $challenge->getHeaderLine('WWW-Authenticate'),
        );

        $refused = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            ['Authorization' => 'Bearer ' . $systemToken],
            'management.acme.clavia.test',
        );
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->getStatusCode());
        self::assertStringContainsString('error="invalid_token"', $refused->getHeaderLine('WWW-Authenticate'));

        $own = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            ['Authorization' => 'Bearer ' . $systemToken],
            self::MANAGEMENT_HOST,
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $own->getStatusCode(), 'On its own tenant it is good.');
    }

    /**
     * §2, *Tenants share a site*; §7 rule 8: the POSTs without a CSRF token take a form of this origin
     * only. Another tenant's page is same-site, so its `Lax` cookies would ride along.
     */
    public function testTheFormsWithoutACsrfTokenRefuseAnotherOrigin(): void
    {
        $this->aTenant('acme');
        $refusals = [
            'another tenant, by Fetch Metadata' => ['Sec-Fetch-Site' => 'same-site'],
            'another site, by Fetch Metadata' => ['Sec-Fetch-Site' => 'cross-site'],
            'another tenant, by Origin' => ['Sec-Fetch-Site' => '', 'Origin' => 'https://auth.acme.clavia.test'],
            'an opaque origin' => ['Sec-Fetch-Site' => '', 'Origin' => 'null'],
            'no word of where it came from' => ['Sec-Fetch-Site' => ''],
        ];

        foreach (['/auth/logout', '/auth/theme', '/auth/language'] as $path) {
            foreach ($refusals as $case => $headers) {
                $response = $this->post($path, ['theme' => 'dark', 'language' => 'fr'], headers: $headers);

                $at = $path . ': ' . $case;
                self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode(), $at);
                self::assertSame([], $response->getHeader('Set-Cookie'), $path . ': nothing changed.');
            }

            $ours = $this->post(
                $path,
                ['theme' => 'dark', 'language' => 'fr'],
                headers: ['Sec-Fetch-Site' => '', 'Origin' => 'https://auth.clavia.test'],
            );
            $at = $path . ': its own origin.';
            self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $ours->getStatusCode(), $at);
            $sameOrigin = $this->post($path, ['theme' => 'dark', 'language' => 'fr']);
            self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $sameOrigin->getStatusCode(), $path);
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
