<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\Registration\RegistrationAccess;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use LogicException;

/**
 * Clients kept in an array, in the order they were first saved.
 */
final class InMemoryClientRepository implements ClientRepository
{
    use TenantPartitioned;
    use LocksInsideATransaction;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['clients'];

    private ?InMemoryClientRegistrationRepository $registrations = null;

    /** @var array<string, Client> */
    private array $clients = [];

    #[\Override]
    public function find(ClientId $id): ?Client
    {
        $this->partition();
        return $this->clients[$id->value] ?? null;
    }

    #[\Override]
    public function lockForChange(ClientId $id): ?Client
    {
        $this->partition();
        $this->assertLockable('A client');

        return $this->find($id);
    }

    #[\Override]
    public function findByName(string $name): ?Client
    {
        $this->partition();
        $named = array_filter($this->clients, static fn (Client $client): bool => $client->name === $name);
        usort(
            $named,
            static fn (Client $a, Client $b): int => [$a->createdAt, $a->id->value] <=> [$b->createdAt, $b->id->value],
        );

        return $named[0] ?? null;
    }

    #[\Override]
    public function registersRedirectOrigin(string $origin): bool
    {
        $this->partition();
        return array_any(
            $this->clients,
            static fn (Client $client): bool => in_array($origin, $client->redirectOrigins(), true),
        );
    }

    #[\Override]
    public function save(Client $client): void
    {
        $this->partition();
        $this->clients[$client->id->value] = $client;
    }

    #[\Override]
    public function delete(ClientId $id): void
    {
        $this->partition();
        unset($this->clients[$id->value]);
    }

    #[\Override]
    public function page(
        PageRequest $request,
        ?RegistrationAccess $registration = null,
        ?array $ids = null,
    ): Page {
        $this->partition();
        $clients = array_values($this->clients);
        if ($ids !== null) {
            $among = array_map(static fn (ClientId $id): string => $id->value, $ids);
            $clients = array_values(array_filter(
                $clients,
                static fn (Client $client): bool => in_array($client->id->value, $among, true),
            ));
        }
        if ($registration !== null) {
            $registrations = $this->registrations
                ?? throw new LogicException('Tell the double about registrations to filter by them.');
            $clients = array_values(array_filter(
                $clients,
                static fn (Client $client): bool => $registrations->find($client->id)?->access === $registration,
            ));
        }

        return InMemoryPaging::page(
            $clients,
            $request,
            static fn (Client $client): array => [$client->id->value, $client->name],
            static fn (Client $client): array => [$client->createdAt, $client->id->value],
        );
    }

    /** The registrations a filter by how clients came in reads. */
    public function knowsRegistrations(InMemoryClientRegistrationRepository $registrations): void
    {
        $this->partition();
        $this->registrations = $registrations;
    }

    /**
     * @return list<Client> Everything stored, for assertions.
     */
    public function all(): array
    {
        $this->partition();
        return array_values($this->clients);
    }
}
