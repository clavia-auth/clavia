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
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Rbac\GrantedPermission;
use Clavia\Domain\Rbac\HolderCounts;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;

/**
 * Roles in memory, honouring the foreign keys PostgreSQL enforces: given the APIs and the
 * accounts, a permission an API no longer defines is granted by no role, and a deleted
 * account holds nothing — applied as the data is read, which is when it shows.
 */
final class InMemoryRoleRepository implements RoleRepository
{
    use TenantPartitioned;
    use LocksInsideATransaction;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['roles', 'assignments', 'throughGroups', 'givenIn'];

    /** @var array<string, Role> By id. */
    private array $roles = [];

    /** @var array<string, array<string, DateTimeImmutable>> When each role was assigned, by user id then role id. */
    private array $assignments = [];

    /** @var array<string, array<string, true>> The assignments a group made, not a hand, by user then role. */
    private array $throughGroups = [];

    /**
     * Roles given within an organisation, when, by organisation id, user id, then role id; a person who left the
     * organisation holds none of them there (the membership's foreign key).
     *
     * @var array<string, array<string, array<string, DateTimeImmutable>>>
     */
    private array $givenIn = [];

    public function __construct(
        private readonly ?InMemoryResourceServerRepository $resourceServers = null,
        private readonly ?InMemoryUserRepository $users = null,
        private readonly ?InMemoryOrganizationRepository $organizations = null,
    ) {
    }

    #[\Override]
    public function find(RoleId $id): ?Role
    {
        $this->partition();
        $role = $this->roles[$id->value] ?? null;

        return $role === null ? null : $this->current($role);
    }

    #[\Override]
    public function lockForChange(RoleId $id): ?Role
    {
        $this->partition();
        $this->assertLockable('A role');

        return $this->find($id);
    }

    #[\Override]
    public function findByName(string $name): ?Role
    {
        $this->partition();
        foreach ($this->roles as $role) {
            if ($role->name === $name) {
                return $this->current($role);
            }
        }

        return null;
    }

    #[\Override]
    public function save(Role $role): void
    {
        $this->partition();
        $other = $this->findByName($role->name);
        if ($other !== null && ! $other->id->equals($role->id)) {
            throw new AlreadyExists('A role with this name already exists.');
        }

        $this->roles[$role->id->value] = $role;
    }

    #[\Override]
    public function delete(RoleId $id): void
    {
        $this->partition();
        unset($this->roles[$id->value]);
        foreach (array_keys($this->assignments) as $user) {
            unset($this->assignments[$user][$id->value]);
        }
        foreach ($this->givenIn as $organization => $members) {
            foreach (array_keys($members) as $user) {
                unset($this->givenIn[$organization][$user][$id->value]);
            }
        }
    }

    #[\Override]
    public function page(PageRequest $request, ?array $ids = null, ?ResourceServerId $resourceServer = null): Page
    {
        $this->partition();
        $roles = array_map($this->current(...), array_values($this->roles));
        if ($ids !== null) {
            $among = array_map(static fn (RoleId $id): string => $id->value, $ids);
            $roles = array_values(array_filter(
                $roles,
                static fn (Role $role): bool => in_array($role->id->value, $among, true),
            ));
        }
        if ($resourceServer !== null) {
            // As storage reads it: what the role grants there now, a permission the API stopped defining gone.
            $roles = array_values(array_filter(
                $roles,
                static fn (Role $role): bool => ! $role->grantsOn($resourceServer)->isEmpty(),
            ));
        }

        return InMemoryPaging::page(
            $roles,
            $request,
            static fn (Role $role): array => [$role->name, $role->description],
            static fn (Role $role): array => [$role->createdAt, $role->id->value],
        );
    }

    #[\Override]
    public function all(): array
    {
        $this->partition();
        $roles = array_map($this->current(...), array_values($this->roles));
        usort($roles, static fn (Role $a, Role $b): int => strcmp($a->name, $b->name));

        return $roles;
    }

    #[\Override]
    public function assign(RoleId $role, UserId $user, DateTimeImmutable $at): void
    {
        $this->partition();
        $this->assignments[$user->value][$role->value] ??= $at;
        unset($this->throughGroups[$user->value][$role->value]);
    }

    #[\Override]
    public function unassign(RoleId $role, UserId $user): void
    {
        $this->partition();
        unset($this->assignments[$user->value][$role->value], $this->throughGroups[$user->value][$role->value]);
    }

    #[\Override]
    public function grantThroughGroup(RoleId $role, UserId $user, DateTimeImmutable $at): bool
    {
        $this->partition();
        if (isset($this->assignments[$user->value][$role->value])) {
            return false;
        }
        $this->assignments[$user->value][$role->value] = $at;
        $this->throughGroups[$user->value][$role->value] = true;

        return true;
    }

    #[\Override]
    public function withdrawGroupGrant(RoleId $role, UserId $user): bool
    {
        $this->partition();
        if (! isset($this->throughGroups[$user->value][$role->value])) {
            return false;
        }
        $this->unassign($role, $user);

        return true;
    }

    #[\Override]
    public function rolesThroughGroups(UserId $user): array
    {
        $this->partition();
        $ids = array_keys(array_filter(
            $this->throughGroups[$user->value] ?? [],
            fn (bool $_, string $role): bool => isset($this->roles[$role], $this->assignments[$user->value][$role]),
            ARRAY_FILTER_USE_BOTH,
        ));
        sort($ids);

        return array_map(static fn (string $id): RoleId => RoleId::fromString($id), $ids);
    }

    #[\Override]
    public function replaceRolesOf(UserId $user, array $roles, DateTimeImmutable $at): void
    {
        $this->partition();
        $kept = [];
        foreach ($roles as $role) {
            $kept[$role->value] = $this->assignments[$user->value][$role->value] ?? $at;
        }
        $this->assignments[$user->value] = $kept;
        // Every role kept is held by hand now.
        unset($this->throughGroups[$user->value]);
    }

    #[\Override]
    public function rolesOf(UserId $user, ?OrganizationId $in = null): array
    {
        $this->partition();
        if (! $this->exists($user)) {
            return [];
        }

        $roles = [];
        $ids = array_keys($this->assignments[$user->value] ?? []);
        if ($in !== null) {
            $ids = array_values(array_unique([...$ids, ...$this->givenThere($in, $user)]));
        }
        foreach ($ids as $id) {
            $role = $this->find(RoleId::fromString($id));
            if ($role !== null) {
                $roles[] = $role;
            }
        }
        usort($roles, static fn (Role $a, Role $b): int => strcmp($a->name, $b->name));

        return $roles;
    }

    #[\Override]
    public function holders(RoleId $role, PageRequest $request): Page
    {
        $this->partition();
        /** @var list<array{UserId, DateTimeImmutable}> $holders */
        $holders = [];
        foreach ($this->assignments as $user => $roles) {
            $userId = UserId::fromString($user);
            if (isset($roles[$role->value], $this->roles[$role->value]) && $this->exists($userId)) {
                $holders[] = [$userId, $roles[$role->value]];
            }
        }
        // Most recently assigned first; among equals, by user id.
        usort($holders, static fn (array $a, array $b): int => [$b[1], $a[0]->value] <=> [$a[1], $b[0]->value]);
        $ids = array_map(static fn (array $holder): UserId => $holder[0], $holders);

        return new Page(array_slice($ids, $request->offset(), $request->perPage), count($ids), $request);
    }

    #[\Override]
    public function holderCounts(array $roles): HolderCounts
    {
        $this->partition();
        $counts = [];
        foreach ($roles as $role) {
            $held = $this->holders($role, PageRequest::of())->total;
            if ($held > 0) {
                $counts[$role->value] = $held;
            }
        }

        return new HolderCounts($counts);
    }

    #[\Override]
    public function permissionsHeld(
        UserId $user,
        ResourceServerId $resourceServer,
        ?OrganizationId $in = null,
    ): ScopeSet {
        $this->partition();
        $held = ScopeSet::empty();
        foreach ($this->rolesOf($user, $in) as $role) {
            $held = $held->union($role->grantsOn($resourceServer));
        }

        return $held;
    }

    #[\Override]
    public function assignIn(OrganizationId $organization, RoleId $role, UserId $user, DateTimeImmutable $at): bool
    {
        $this->partition();
        if (isset($this->givenIn[$organization->value][$user->value][$role->value])) {
            return false;
        }
        $this->givenIn[$organization->value][$user->value][$role->value] = $at;

        return true;
    }

    #[\Override]
    public function unassignIn(OrganizationId $organization, RoleId $role, UserId $user): bool
    {
        $this->partition();
        if (! isset($this->givenIn[$organization->value][$user->value][$role->value])) {
            return false;
        }
        unset($this->givenIn[$organization->value][$user->value][$role->value]);

        return true;
    }

    #[\Override]
    public function rolesIn(OrganizationId $organization, UserId $user): array
    {
        $this->partition();
        if (! $this->exists($user)) {
            return [];
        }
        $roles = [];
        foreach ($this->givenThere($organization, $user) as $id) {
            $role = $this->find(RoleId::fromString($id));
            if ($role !== null) {
                $roles[] = $role;
            }
        }
        usort($roles, static fn (Role $a, Role $b): int => strcmp($a->name, $b->name));

        return $roles;
    }

    /**
     * The ids of the roles given to the person within the organisation, as the membership's foreign key leaves them:
     * none once they left it, and none given in a membership before the one they hold now (a person who left and came
     * back lost those). Every one without the organisations' double.
     *
     * @return list<string>
     */
    private function givenThere(OrganizationId $organization, UserId $user): array
    {
        $given = $this->givenIn[$organization->value][$user->value] ?? [];
        if ($this->organizations === null) {
            return array_keys($given);
        }
        $joinedAt = $this->organizations->joinedAt($organization, $user);

        return $joinedAt === null ? [] : array_keys(array_filter(
            $given,
            static fn (DateTimeImmutable $assignedAt): bool => $assignedAt >= $joinedAt,
        ));
    }

    /** The role as storage would show it: without a permission its API no longer defines. */
    private function current(Role $role): Role
    {
        $resourceServers = $this->resourceServers;
        if ($resourceServers === null) {
            return $role;
        }

        $defined = static function (GrantedPermission $granted) use ($resourceServers): bool {
            return $resourceServers->find($granted->resourceServerId)?->defines($granted->value) === true;
        };

        return $role->granting(array_values(array_filter($role->permissions, $defined)));
    }

    private function exists(UserId $user): bool
    {
        return $this->users === null || $this->users->find($user) !== null;
    }
}
