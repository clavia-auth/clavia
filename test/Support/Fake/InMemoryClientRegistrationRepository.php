<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\Registration\ClientRegistration;
use Clavia\Domain\Client\Registration\ClientRegistrationRepository;
use Clavia\Domain\Client\Registration\RegistrationAccess;
use Clavia\Domain\Shared\Digest;
use DateTimeImmutable;

/**
 * Registrations in memory, honouring the foreign key PostgreSQL enforces: given the clients, a
 * deleted client has no registration, applied as the data is read.
 */
final class InMemoryClientRegistrationRepository implements ClientRegistrationRepository
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['registrations'];

    /** @var array<string, ClientRegistration> By client id. */
    private array $registrations = [];

    public function __construct(private readonly ?InMemoryClientRepository $clients = null)
    {
    }

    #[\Override]
    public function add(ClientRegistration $registration): void
    {
        $this->partition();
        $this->registrations[$registration->clientId->value] = $registration;
    }

    #[\Override]
    public function find(ClientId $clientId): ?ClientRegistration
    {
        $this->partition();
        if ($this->clients !== null && $this->clients->find($clientId) === null) {
            return null;
        }

        return $this->registrations[$clientId->value] ?? null;
    }

    #[\Override]
    public function findByAccessToken(Digest $digest): ?ClientRegistration
    {
        $this->partition();
        foreach ($this->registrations as $registration) {
            if ($registration->accessTokenDigest->equals($digest)) {
                return $this->find($registration->clientId);
            }
        }

        return null;
    }

    #[\Override]
    public function ofClients(array $clientIds): array
    {
        $this->partition();
        return array_values(array_filter(array_map($this->find(...), $clientIds)));
    }

    #[\Override]
    public function markUsed(ClientId $clientId, DateTimeImmutable $at): void
    {
        $this->partition();
        $registration = $this->registrations[$clientId->value] ?? null;
        $last = $registration?->lastUsedAt;
        if ($registration === null || ($last !== null && $last >= $at->modify('-1 day'))) {
            return;
        }
        $this->registrations[$clientId->value] = new ClientRegistration(
            $registration->clientId,
            $registration->accessTokenDigest,
            $registration->initialAccessTokenId,
            $registration->registeredAt,
            $registration->firstUsedAt ?? $at,
            $registration->access,
            $at,
        );
    }

    #[\Override]
    public function neverUsedSince(DateTimeImmutable $before): array
    {
        $this->partition();
        return $this->select(
            static fn (ClientRegistration $r): bool => $r->access === RegistrationAccess::Protected
                && $r->firstUsedAt === null && $r->registeredAt < $before,
            static fn (ClientRegistration $r): array => [$r->registeredAt, $r->clientId->value],
        );
    }

    #[\Override]
    public function countOpenNeverUsed(): int
    {
        $this->partition();
        return count($this->select(
            static fn (ClientRegistration $r): bool => $r->access === RegistrationAccess::Open
                && $r->firstUsedAt === null,
            static fn (ClientRegistration $r): array => [$r->clientId->value],
        ));
    }

    #[\Override]
    public function openNeverUsedSince(DateTimeImmutable $before): array
    {
        $this->partition();
        return $this->select(
            static fn (ClientRegistration $r): bool => $r->access === RegistrationAccess::Open
                && $r->firstUsedAt === null && $r->registeredAt < $before,
            static fn (ClientRegistration $r): array => [$r->registeredAt, $r->clientId->value],
        );
    }

    #[\Override]
    public function openIdleSince(DateTimeImmutable $before): array
    {
        $this->partition();
        return $this->select(
            static fn (ClientRegistration $r): bool => $r->access === RegistrationAccess::Open
                && $r->lastUsedAt !== null && $r->lastUsedAt < $before,
            static fn (ClientRegistration $r): array => [$r->lastUsedAt, $r->clientId->value],
        );
    }

    /**
     * @param callable(ClientRegistration): bool  $matches
     * @param callable(ClientRegistration): array<mixed> $order
     *
     * @return list<ClientId>
     */
    private function select(callable $matches, callable $order): array
    {
        $found = [];
        foreach ($this->registrations as $registration) {
            $current = $this->find($registration->clientId);
            if ($current !== null && $matches($current)) {
                $found[] = $current;
            }
        }
        usort($found, static fn (ClientRegistration $a, ClientRegistration $b): int => $order($a) <=> $order($b));

        return array_map(static fn (ClientRegistration $registration): ClientId => $registration->clientId, $found);
    }

    #[\Override]
    public function save(ClientRegistration $registration): void
    {
        $this->partition();
        if (isset($this->registrations[$registration->clientId->value])) {
            $this->registrations[$registration->clientId->value] = $registration;
        }
    }
}
