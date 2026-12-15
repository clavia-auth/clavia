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
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;

final class InMemoryClientGrantRepository implements ClientGrantRepository
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['grants'];

    /** @var array<string, ClientGrant> */
    private array $grants = [];

    #[\Override]
    public function find(ClientId $client, ResourceServerId $resourceServer, SubjectType $subject): ?ClientGrant
    {
        $this->partition();
        return $this->grants[self::key($client, $resourceServer, $subject)] ?? null;
    }

    /** Nothing runs alongside in memory: the lock is the database's. */
    #[\Override]
    public function lockForIssuance(
        ClientId $client,
        ResourceServerId $resourceServer,
        SubjectType $subject,
    ): ?ClientGrant {
        $this->partition();
        return $this->find($client, $resourceServer, $subject);
    }

    #[\Override]
    public function save(ClientGrant $grant): void
    {
        $this->partition();
        $key = self::key($grant->clientId, $grant->resourceServerId, $grant->subject);
        $existing = $this->grants[$key] ?? null;

        // The first grant's creation date is kept, as the table's upsert keeps it.
        $this->grants[$key] = $existing === null ? $grant : ClientGrant::reconstitute(
            $grant->clientId,
            $grant->resourceServerId,
            $grant->scopes,
            $existing->createdAt,
            $grant->updatedAt,
            $grant->subject,
        );
    }

    #[\Override]
    public function remove(ClientId $client, ResourceServerId $resourceServer, SubjectType $subject): bool
    {
        $this->partition();
        $key = self::key($client, $resourceServer, $subject);
        $held = isset($this->grants[$key]);
        unset($this->grants[$key]);

        return $held;
    }

    #[\Override]
    public function forClient(ClientId $client, SubjectType $subject, PageRequest $request): Page
    {
        $this->partition();
        return $this->page(
            static fn (ClientGrant $grant): bool => $grant->clientId->equals($client) && $grant->subject === $subject,
            static fn (ClientGrant $grant): string => $grant->resourceServerId->value,
            $request,
        );
    }

    #[\Override]
    public function forResourceServer(
        ResourceServerId $resourceServer,
        SubjectType $subject,
        PageRequest $request,
    ): Page {
        $this->partition();
        return $this->page(
            static fn (ClientGrant $grant): bool => $grant->resourceServerId->equals($resourceServer)
                && $grant->subject === $subject,
            static fn (ClientGrant $grant): string => $grant->clientId->value,
            $request,
        );
    }

    private static function key(ClientId $client, ResourceServerId $resourceServer, SubjectType $subject): string
    {
        return $client->value . '|' . $resourceServer->value . '|' . $subject->value;
    }

    /** Drop every grant on an API that was deleted. */
    public function forgetApi(ResourceServerId $resourceServer): void
    {
        $this->partition();
        $this->grants = array_filter(
            $this->grants,
            static fn (ClientGrant $grant): bool => ! $grant->resourceServerId->equals($resourceServer),
        );
    }

    /**
     * @param callable(ClientGrant): bool   $matches
     * @param callable(ClientGrant): string $tieBreaker
     *
     * @return Page<ClientGrant>
     */
    private function page(callable $matches, callable $tieBreaker, PageRequest $request): Page
    {
        $grants = array_values(array_filter($this->grants, $matches));
        usort(
            $grants,
            static fn (ClientGrant $a, ClientGrant $b): int => [$a->createdAt, $tieBreaker($a)]
                <=> [$b->createdAt, $tieBreaker($b)],
        );

        return new Page(array_slice($grants, $request->offset(), $request->perPage), count($grants), $request);
    }
}
