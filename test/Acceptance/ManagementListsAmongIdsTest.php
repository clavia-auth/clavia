<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Url;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * `ids` on the lists of users, clients and roles (#453): the people, applications and roles a list of
 * ids points at (a relationship's subjects, say) named in one request per kind, each id a parameter of
 * its own, under the scope of the list.
 */
final class ManagementListsAmongIdsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string NOBODY = '7d1e0c55-2b0f-4c1e-9a5d-0f6b3c2a1e99';

    public function testUsersAreListedAmongTheIdsAnUnknownOneLeftOutTheOtherParametersApplying(): void
    {
        $this->adminToken();
        $ada = $this->created('/api/v1/users', ['email' => 'ada@example.com']);
        $grace = $this->created('/api/v1/users', ['email' => 'grace@example.com']);
        $this->created('/api/v1/users', ['email' => 'alan@example.com']);

        $page = $this->listed('/api/v1/users', [$ada, self::NOBODY, $grace]);
        self::assertSame(['grace@example.com', 'ada@example.com'], array_column($page['items'], 'email'));
        self::assertSame(2, $page['total']);

        $first = $this->listed('/api/v1/users', [$ada, $grace], 'per_page=1');
        self::assertSame([['grace@example.com'], 2], [array_column($first['items'], 'email'), $first['total']]);
        self::assertSame(
            ['ada@example.com'],
            array_column($this->listed('/api/v1/users', [$ada, $grace], 'q=ADA')['items'], 'email'),
        );
    }

    public function testClientsAreListedAmongTheIdsEachOneValueThoughItHoldsAComma(): void
    {
        $this->adminToken();
        $this->aClient('reports,eu', 'Reports (EU)');
        $this->aClient('billing', 'Billing');
        $this->aClient('audit', 'Audit');

        $page = $this->listed('/api/v1/clients', ['reports,eu', 'nobody', 'billing']);
        self::assertSame(['Billing', 'Reports (EU)'], array_column($page['items'], 'name'));
        self::assertSame(2, $page['total']);
        // One value, never split at its comma.
        self::assertSame(
            ['reports,eu'],
            array_column($this->listed('/api/v1/clients', ['reports,eu'])['items'], 'client_id'),
        );
    }

    public function testRolesAreListedAmongTheIds(): void
    {
        $this->adminToken();
        $editor = $this->created('/api/v1/roles', ['name' => 'Report editor']);
        $this->created('/api/v1/roles', ['name' => 'Report reader']);
        $auditor = $this->created('/api/v1/roles', ['name' => 'Auditor']);

        $page = $this->listed('/api/v1/roles', [$editor, $auditor, 'rol_AAAAAAAAAAAAAAAA']);
        self::assertSame(['Auditor', 'Report editor'], array_column($page['items'], 'name'));
        self::assertSame(2, $page['total']);
    }

    public function testIdsBuiltWrongAreRefusedAtTheParameter(): void
    {
        $this->adminToken();
        $many = array_map(static fn (int $i): string => sprintf('7d1e0c55-2b0f-4c1e-9a5d-%012d', $i), range(1, 101));

        foreach (
            [
                'more than 100' => ['/api/v1/users', $many],
                'one twice' => ['/api/v1/users', [self::NOBODY, self::NOBODY]],
                // A comma is no separator: these are one value, which is no user id.
                'joined by a comma' => ['/api/v1/users', [self::NOBODY . ',' . self::NOBODY]],
                'not a role id' => ['/api/v1/roles', ['admin']],
                'a client id with a colon' => ['/api/v1/clients', ['a:b']],
            ] as $case => [$path, $ids]
        ) {
            $response = $this->among($path, $ids);

            self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode(), $case);
            self::assertSame('ids', self::document($response)['errors'][0]['parameter'] ?? null, $case);
        }
    }

    public function testEachListKeepsItsOwnScope(): void
    {
        $this->adminToken(['read:roles']);

        foreach (['/api/v1/users' => self::NOBODY, '/api/v1/clients' => 'billing'] as $path => $id) {
            self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $this->among($path, [$id])->getStatusCode(), $path);
        }
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->among('/api/v1/roles', ['rol_AAAAAAAAAAAAAAAA'])->getStatusCode(),
        );
    }

    /**
     * @param list<string> $ids
     *
     * @return array{items: list<array<string, mixed>>, total: int}
     */
    private function listed(string $path, array $ids, string $more = ''): array
    {
        $response = $this->among($path, $ids, $more);
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());

        /** @var array{items: list<array<string, mixed>>, total: int} */
        return self::document($response);
    }

    /** @param list<string> $ids Each sent as a parameter of its own. */
    private function among(string $path, array $ids, string $more = ''): ResponseInterface
    {
        $query = implode('&', array_map(static fn (string $id): string => 'ids=' . rawurlencode($id), $ids));

        return $this->api(RequestMethodInterface::METHOD_GET, $path . '?' . $query . ($more === '' ? '' : '&' . $more));
    }

    /** @param array<string, mixed> $body */
    private function created(string $path, array $body): string
    {
        $response = $this->api(RequestMethodInterface::METHOD_POST, $path, $body);
        $status = $response->getStatusCode();
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $status, (string) $response->getBody());
        $id = self::document($response)['id'] ?? null;
        self::assertIsString($id);

        return $id;
    }

    private function aClient(string $id, string $name): void
    {
        $this->container()->get(ClientRepository::class)->save(Client::register(
            ClientId::fromString($id),
            $name,
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [Url::fromString('https://app.example/callback')],
            [GrantType::AuthorizationCode],
            [ResponseType::Code],
            $this->container()->get(Clock::class)->now(),
        ));
    }
}
