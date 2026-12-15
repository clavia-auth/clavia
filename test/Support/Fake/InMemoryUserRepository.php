<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserQuery;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use LogicException;

/**
 * Users kept in an array. Stores and returns copies, like a database would: changing an
 * object after saving it, or one that was fetched, changes nothing until it is saved.
 */
final class InMemoryUserRepository implements UserRepository
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['users'];

    /** @var array<string, User> */
    private array $users = [];

    /**
     * Run once, just before the next lock: another request that changes the account and commits first, for a test of
     * a change that must be made from the account as it is then.
     *
     * @var (\Closure(): void)|null
     */
    public ?\Closure $beforeLock = null;

    /** With a transaction manager, locking outside a transaction is refused, as the real adapter refuses it. */
    public function __construct(private readonly ?InMemoryTransactionManager $transactions = null)
    {
    }

    #[\Override]
    public function lockForChange(UserId $id): ?User
    {
        $this->partition();
        if ($this->transactions !== null && ! $this->transactions->isActive()) {
            throw new LogicException('An account can only be locked inside a transaction.');
        }
        $meanwhile = $this->beforeLock;
        $this->beforeLock = null;
        if ($meanwhile !== null) {
            $meanwhile();
        }

        return $this->find($id);
    }

    #[\Override]
    public function find(UserId $id): ?User
    {
        $this->partition();
        return isset($this->users[$id->value]) ? clone $this->users[$id->value] : null;
    }

    #[\Override]
    public function findByEmail(ConnectionName $connection, string $email): ?User
    {
        $this->partition();
        $match = array_find(
            $this->users,
            static fn (User $user): bool => $user->connection->equals($connection) && $user->email === $email,
        );

        return $match === null ? null : clone $match;
    }

    #[\Override]
    public function matchingEmail(string $email, array $connections): array
    {
        $this->partition();
        $matches = array_filter(
            $this->users,
            static fn (User $user): bool => mb_strtolower($user->email) === mb_strtolower($email)
                && array_any($connections, static fn (ConnectionName $in): bool => $in->equals($user->connection)),
        );
        usort($matches, static fn (User $a, User $b): int => $a->createdAt <=> $b->createdAt);

        return array_map(static fn (User $user): User => clone $user, $matches);
    }

    #[\Override]
    public function countIn(ConnectionName $connection): int
    {
        $this->partition();
        return count(array_filter(
            $this->users,
            static fn (User $user): bool => $user->connection->equals($connection),
        ));
    }

    #[\Override]
    public function inConnection(ConnectionName $connection, ?UserId $after, int $limit): array
    {
        $this->partition();
        $found = array_filter(
            $this->users,
            static fn (User $user): bool => $user->connection->equals($connection)
                && ($after === null || strcmp($user->id->value, $after->value) > 0),
        );
        usort($found, static fn (User $a, User $b): int => strcmp($a->id->value, $b->id->value));

        return array_map(static fn (User $user): User => clone $user, array_slice($found, 0, $limit));
    }

    #[\Override]
    public function save(User $user): void
    {
        $this->partition();
        $other = $this->findByEmail($user->connection, $user->email);
        if ($other !== null && ! $other->id->equals($user->id)) {
            throw new AlreadyExists('Another account in this connection uses this address.');
        }

        $this->users[$user->id->value] = clone $user;
    }

    #[\Override]
    public function delete(UserId $id): void
    {
        $this->partition();
        unset($this->users[$id->value]);
    }

    #[\Override]
    public function page(PageRequest $request, UserQuery $query = new UserQuery()): Page
    {
        $this->partition();
        return InMemoryPaging::page(
            array_map(
                static fn (User $user): User => clone $user,
                array_values(array_filter($this->users, $query->matches(...))),
            ),
            $request,
            static fn (User $user): array => [$user->email],
            static fn (User $user): array => [$user->createdAt, $user->id->value],
        );
    }
}
