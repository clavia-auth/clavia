<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use DateTimeImmutable;

/**
 * Organisations in memory, honouring the foreign keys PostgreSQL enforces: given the accounts, a deleted account
 * belongs to nothing, applied as the data is read. Each tenant's apart ({@see TenantPartitioned}).
 */
final class InMemoryOrganizationRepository implements OrganizationRepository
{
    use TenantPartitioned;
    use LocksInsideATransaction;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['organizations', 'members'];

    /** @var array<string, Organization> By id. */
    private array $organizations = [];

    /** @var array<string, array<string, DateTimeImmutable>> When each person joined, by organisation then user id. */
    private array $members = [];

    public function __construct(private readonly ?InMemoryUserRepository $users = null)
    {
    }

    #[\Override]
    public function find(OrganizationId $id): ?Organization
    {
        $this->partition();

        return $this->organizations[$id->value] ?? null;
    }

    #[\Override]
    public function lockForChange(OrganizationId $id): ?Organization
    {
        $this->partition();
        $this->assertLockable('An organization');

        return $this->find($id);
    }

    #[\Override]
    public function findByName(OrganizationName $name): ?Organization
    {
        $this->partition();
        foreach ($this->organizations as $organization) {
            if ($organization->name->equals($name)) {
                return $organization;
            }
        }

        return null;
    }

    #[\Override]
    public function save(Organization $organization): void
    {
        $this->partition();
        $other = $this->findByName($organization->name);
        if ($other !== null && ! $other->id->equals($organization->id)) {
            throw new AlreadyExists('An organization with this name already exists.');
        }
        $this->organizations[$organization->id->value] = $organization;
    }

    #[\Override]
    public function delete(OrganizationId $id): void
    {
        $this->partition();
        unset($this->organizations[$id->value], $this->members[$id->value]);
    }

    #[\Override]
    public function page(PageRequest $request): Page
    {
        $this->partition();

        return InMemoryPaging::page(
            array_values($this->organizations),
            $request,
            static fn (Organization $organization): array => [$organization->name->value, $organization->displayName],
            static fn (Organization $organization): array => [$organization->createdAt, $organization->id->value],
        );
    }

    #[\Override]
    public function addMember(OrganizationId $organization, UserId $user, DateTimeImmutable $at): bool
    {
        $this->partition();
        if (isset($this->members[$organization->value][$user->value])) {
            return false;
        }
        $this->members[$organization->value][$user->value] = $at;

        return true;
    }

    #[\Override]
    public function removeMember(OrganizationId $organization, UserId $user): bool
    {
        $this->partition();
        if (! isset($this->members[$organization->value][$user->value])) {
            return false;
        }
        unset($this->members[$organization->value][$user->value]);

        return true;
    }

    #[\Override]
    public function isMember(OrganizationId $organization, UserId $user): bool
    {
        $this->partition();

        return isset($this->members[$organization->value][$user->value]) && $this->exists($user);
    }

    #[\Override]
    public function members(OrganizationId $organization, PageRequest $request): Page
    {
        $this->partition();
        /** @var list<array{UserId, DateTimeImmutable}> $members */
        $members = [];
        foreach ($this->members[$organization->value] ?? [] as $user => $joinedAt) {
            $id = UserId::fromString($user);
            if ($this->exists($id)) {
                $members[] = [$id, $joinedAt];
            }
        }
        // Most recently joined first; among equals, by user id.
        usort($members, static fn (array $a, array $b): int => [$b[1], $a[0]->value] <=> [$a[1], $b[0]->value]);
        $ids = array_map(static fn (array $member): UserId => $member[0], $members);

        return new Page(array_slice($ids, $request->offset(), $request->perPage), count($ids), $request);
    }

    #[\Override]
    public function organizationsOf(UserId $user): array
    {
        $this->partition();
        if (! $this->exists($user)) {
            return [];
        }
        $organizations = array_values(array_filter(
            $this->organizations,
            fn (Organization $organization): bool => isset($this->members[$organization->id->value][$user->value]),
        ));
        usort(
            $organizations,
            static fn (Organization $a, Organization $b): int => strcmp($a->name->value, $b->name->value),
        );

        return $organizations;
    }

    /** When the person's current membership began, or null when they are none: what the double's foreign keys read. */
    public function joinedAt(OrganizationId $organization, UserId $user): ?DateTimeImmutable
    {
        $this->partition();

        return $this->isMember($organization, $user) ? $this->members[$organization->value][$user->value] : null;
    }

    private function exists(UserId $user): bool
    {
        return $this->users === null || $this->users->find($user) !== null;
    }
}
