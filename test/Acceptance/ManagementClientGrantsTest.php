<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Port\PasswordHasher;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\ResourceServer\Permission;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;

/**
 * Reading client grants on the Management API (docs/design/client-grants.md §5.3): a client's, and an
 * API's, each against the contract.
 */
final class ManagementClientGrantsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string REPORTS = 'https://reports.example/api/';
    private const string CLIENT_GRANTS = '/api/v1/clients/' . self::TEST_M2M_CLIENT_ID . '/grants';

    public function testAClientsGrantsNameEachApiAndWhatATokenCanCarryNow(): void
    {
        $this->adminToken();
        $client = $this->client(self::TEST_M2M_CLIENT_ID);
        $reports = $this->anApi(self::REPORTS, ['read:reports', 'write:reports']);
        $this->grantClient($client, $reports, 'read:reports write:reports');
        // The API stops defining a scope the grant still records.
        $this->container()->get(ResourceServerRepository::class)->save(
            $reports->withPermissions([Permission::of('read:reports')]),
        );

        $response = $this->api(RequestMethodInterface::METHOD_GET, self::CLIENT_GRANTS);

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        $page = self::document($response);
        self::assertSame(2, $page['total']);
        $grants = self::byAudience($page);
        self::assertSame(self::TEST_M2M_CLIENT_ID, $grants[self::REPORTS]['client_id']);
        self::assertSame($reports->id->value, $grants[self::REPORTS]['resource_server_id']);
        self::assertFalse($grants[self::REPORTS]['is_system']);
        self::assertSame(['read:reports', 'write:reports'], $grants[self::REPORTS]['scopes']);
        self::assertSame(['read:reports'], $grants[self::REPORTS]['grantable']);
        self::assertTrue($grants[self::MANAGEMENT_API]['is_system'], "The Management API's grant is listed.");
    }

    public function testTheGrantsOnAnApiNameEachClient(): void
    {
        $this->adminToken();
        $reports = $this->anApi(self::REPORTS, ['read:reports']);
        $this->grantClient($this->client(self::TEST_M2M_CLIENT_ID), $reports, 'read:reports');
        $this->grantClient($this->machineClient('nightly-export'), $reports, '');

        $all = self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/resource-servers/' . $reports->id->value . '/grants',
        ));
        $one = self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/resource-servers/' . $reports->id->value . '/grants',
            query: ['per_page' => '1', 'page' => '2'],
        ));

        self::assertSame(2, $all['total']);
        self::assertIsArray($all['items']);
        $clients = array_map(static function (mixed $grant): mixed {
            self::assertIsArray($grant);

            return $grant['client_id'];
        }, $all['items']);
        sort($clients);
        self::assertSame(['nightly-export', self::TEST_M2M_CLIENT_ID], $clients);
        self::assertSame(2, $one['total']);
        self::assertIsArray($one['items']);
        self::assertCount(1, $one['items']);
    }

    public function testAnUnknownClientOrApiIsNotFound(): void
    {
        $this->adminToken();

        $client = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/clients/nobody/grants');
        $api = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/resource-servers/rs_0000000000000000/grants');

        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $client->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $api->getStatusCode());
    }

    public function testReadingGrantsNeedsItsOwnScope(): void
    {
        $this->adminToken(['read:clients', 'read:resource_servers']);

        $response = $this->api(RequestMethodInterface::METHOD_GET, self::CLIENT_GRANTS);

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode());
        self::assertSame('insufficient_scope', self::document($response)['error']);
        self::assertStringContainsString('read:client_grants', $response->getHeaderLine('WWW-Authenticate'));
    }

    private function client(string $id): Client
    {
        $client = $this->container()->get(ClientRepository::class)->find(ClientId::fromString($id));
        self::assertNotNull($client);

        return $client;
    }

    /** Another machine client, beside the fixtures' own. */
    private function machineClient(string $id): Client
    {
        $client = Client::register(
            ClientId::fromString($id),
            'Nightly export',
            ClientType::Confidential,
            ClientAuthMethod::ClientSecretBasic,
            $this->container()->get(PasswordHasher::class)->hash('nightly-export-secret'),
            [],
            [GrantType::ClientCredentials],
            [],
            $this->container()->get(Clock::class)->now(),
        );
        $this->container()->get(ClientRepository::class)->save($client);

        return $client;
    }

    /**
     * @param array<array-key, mixed> $page
     *
     * @return array<string, array<array-key, mixed>>
     */
    private static function byAudience(array $page): array
    {
        self::assertIsArray($page['items']);
        $grants = [];
        foreach ($page['items'] as $grant) {
            self::assertIsArray($grant);
            self::assertIsString($grant['audience']);
            $grants[$grant['audience']] = $grant;
        }

        return $grants;
    }
}
