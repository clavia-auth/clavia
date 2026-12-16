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
use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Shared\Url;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FakeHttpClient;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\RequestObjectSigner;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response\TextResponse;
use Psr\Http\Client\ClientInterface;
use Symfony\Component\Console\Application as ConsoleApplication;
use Symfony\Component\Console\Tester\ApplicationTester;

/**
 * #510 (docs/design/multi-tenancy-organisations.md §2, §5.7): the dashboard's client in every tenant, on its own
 * management host, authenticated by the dashboard's one key; an assertion for one tenant gets nothing at another.
 */
final class DashboardClientsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string DASHBOARD_KEYS = 'https://keys.acme.example/dashboard/jwks.json';
    private const string ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    private RequestObjectSigner $key;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->boot(['CLAVIA_DASHBOARD_JWKS_URI' => self::DASHBOARD_KEYS]);
        $this->key = RequestObjectSigner::es256('dashboard-1');
        $published = json_encode($this->key->jwksArray(), JSON_THROW_ON_ERROR);
        $this->container()->setService(ClientInterface::class, new FakeHttpClient(
            static fn (): TextResponse => new TextResponse($published, headers: ['Content-Type' => 'application/json']),
        ));
        $this->container()->setService(
            OutboundUrlPolicy::class,
            new OutboundUrlPolicy(false, static fn (): array => ['93.184.216.34']),
        );
    }

    public function testATenantStartsWithTheDashboardsClientOnItsOwnHost(): void
    {
        $this->adminToken();
        $created = $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/tenants',
            ['slug' => 'globex', 'name' => 'Globex'],
        );
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());

        $client = $this->dashboardClientIn('globex');
        self::assertNotNull($client);
        self::assertSame(ClientAuthMethod::PrivateKeyJwt, $client->authMethod);
        self::assertSame(self::DASHBOARD_KEYS, $client->jwksUri?->uri->value);
        self::assertSame(
            ['https://management.globex.clavia.test/dashboard/auth/callback'],
            array_map(static fn (Url $uri): string => $uri->value, $client->redirectUris),
        );
        self::assertNull($this->dashboardClientIn(null), "The system tenant's is left as it was.");
    }

    public function testTheCommandServesEveryTenantAndTheSystemOneWhenAsked(): void
    {
        $this->adminToken();
        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', ['slug' => 'globex', 'name' => 'Globex']);
        $console = $this->console();

        self::assertSame(0, $console->run(['command' => 'dashboard:register']), $console->getDisplay());
        self::assertStringContainsString('Updated clavia-dashboard in globex.', $console->getDisplay());
        self::assertNull($this->dashboardClientIn(null));

        self::assertSame(0, $console->run(['command' => 'dashboard:register', '--include-system' => true]));
        self::assertStringContainsString('Registered clavia-dashboard in the system tenant.', $console->getDisplay());
        self::assertSame(
            ['https://management.clavia.test/dashboard/auth/callback'],
            array_map(static fn (Url $uri): string => $uri->value, $this->dashboardClientIn(null)->redirectUris ?? []),
        );
    }

    /** One key opens every tenant's client, and an assertion names the tenant it is for: it counts there alone. */
    public function testAnAssertionMadeForOneTenantGetsNothingAtAnother(): void
    {
        $this->adminToken();
        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', ['slug' => 'globex', 'name' => 'Globex']);
        self::assertSame(0, $this->console()->run(['command' => 'dashboard:register', '--include-system' => true]));
        $forGlobex = fn (): string => $this->key->sign([
            'iss' => RegisterDashboardClient::CLIENT_ID,
            'sub' => RegisterDashboardClient::CLIENT_ID,
            'aud' => 'https://auth.globex.clavia.test',
            'exp' => time() + 60,
            'jti' => bin2hex(random_bytes(8)),
        ], ['typ' => 'client-authentication+jwt']);
        $introspect = fn (string $host, string $assertion): int => $this->post(
            '/oauth2/introspect',
            ['token' => 'nobodys', 'client_assertion_type' => self::ASSERTION_TYPE, 'client_assertion' => $assertion],
            host: $host,
        )->getStatusCode();

        self::assertSame(StatusCodeInterface::STATUS_OK, $introspect('auth.globex.clavia.test', $forGlobex()));
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $introspect(self::AUTH_HOST, $forGlobex()));
    }

    public function testWithoutTheDashboardsKeysTheCommandRefuses(): void
    {
        $this->boot([]);
        $console = $this->console();

        self::assertSame(78, $console->run(['command' => 'dashboard:register']));
        self::assertStringContainsString('CLAVIA_DASHBOARD_JWKS_URI', $console->getDisplay());
    }

    private function dashboardClientIn(?string $slug): ?Client
    {
        $clients = $this->container()->get(ClientRepository::class);
        $find = static fn (): ?Client => $clients->find(ClientId::fromString(RegisterDashboardClient::CLIENT_ID));
        if ($slug === null) {
            return $find();
        }
        $tenant = $this->container()->get(TenantRepository::class)->bySlug(TenantSlug::fromString($slug));
        self::assertNotNull($tenant);

        return $this->container()->get(TenantScope::class)->within($tenant->identity(), $find);
    }

    private function console(): ApplicationTester
    {
        /** @var ConsoleApplication $console */
        $console = $this->container()->get(ConsoleApplication::class);
        self::assertInstanceOf(TenantConsole::class, $console);
        $console->setAutoExit(false);

        return new ApplicationTester($console);
    }
}
