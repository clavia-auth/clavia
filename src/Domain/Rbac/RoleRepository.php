<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Rbac;

use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;

/**
 * The roles, and who holds them.
 *
 * Storage keeps both honest by itself: a role grants a permission through a foreign key
 * onto the API's permission, and holds a user through one onto the account, so a
 * permission an API stops defining leaves every role, and a deleted account or role
 * leaves every assignment. Nothing here can name what no longer exists.
 */
interface RoleRepository
{
    public function find(RoleId $id): ?Role;

    /**
     * The role, its row locked until the transaction ends, for a change saved whole: another request's change waits
     * for it, and is never saved over from an older copy (#464). Only inside a transaction.
     */
    public function lockForChange(RoleId $id): ?Role;

    public function findByName(string $name): ?Role;

    /**
     * Create the role, or replace its name, description and permissions.
     *
     * @throws AlreadyExists When another role has the name.
     */
    public function save(Role $role): void;

    /** Remove the role, and with it every assignment of it. */
    public function delete(RoleId $id): void;

    /**
     * Roles newest first, searching the name and the description.
     *
     * @param list<RoleId>|null     $ids            Only the roles among these, the search still applying; an id
     *                                              naming no role is left out. Null for every role.
     * @param ResourceServerId|null $resourceServer Only the roles granting at least one permission on this API:
     *                                              who loses access when it, or one of its permissions, goes. An
     *                                              API that does not exist names none. Null for every role.
     *
     * @return Page<Role>
     */
    public function page(PageRequest $request, ?array $ids = null, ?ResourceServerId $resourceServer = null): Page;

    /**
     * How many people hold each of `$roles`, by hand or through a group, deactivated accounts included: one
     * count for them all, never their holders read (a page of roles says how many hold each).
     *
     * @param list<RoleId> $roles
     */
    public function holderCounts(array $roles): HolderCounts;

    /**
     * Every role, by name: for the shell, where there are few enough to print.
     *
     * @return list<Role>
     */
    public function all(): array;

    /**
     * Give the role to the user, by an operator's hand: a group that also grants it will not take it
     * away. Giving it again changes nothing but that.
     */
    public function assign(RoleId $role, UserId $user, DateTimeImmutable $at): void;

    /**
     * Take the role from the user, however it was given. Taking one they do not hold changes nothing.
     */
    public function unassign(RoleId $role, UserId $user): void;

    /**
     * Give the role to the user through a directory's group (docs/design/scim-provisioning.md §5.5),
     * unless they already hold it, by hand or through another group.
     *
     * @return bool Whether they hold it now and did not before.
     */
    public function grantThroughGroup(RoleId $role, UserId $user, DateTimeImmutable $at): bool;

    /**
     * Take back a role a group gave: one given by hand stays.
     *
     * @return bool Whether it was taken.
     */
    public function withdrawGroupGrant(RoleId $role, UserId $user): bool;

    /**
     * The roles the user holds through groups alone, not by hand.
     *
     * @return list<RoleId>
     */
    public function rolesThroughGroups(UserId $user): array;

    /**
     * Make the user hold exactly `$roles`, by hand. A role they keep keeps when it was assigned.
     *
     * @param list<RoleId> $roles
     */
    public function replaceRolesOf(UserId $user, array $roles, DateTimeImmutable $at): void;

    /**
     * The roles the user holds, by name: everywhere in the tenant, and, given an organisation, within it too.
     *
     * @return list<Role>
     */
    public function rolesOf(UserId $user, ?OrganizationId $in = null): array;

    /**
     * Give the role to a member of the organisation, within it (docs/design/multi-tenancy-organisations.md §2): they
     * hold it there as well as their tenant-wide roles, and lose it when they leave. Giving it again changes nothing.
     *
     * @return bool Whether they hold it there now and did not before.
     */
    public function assignIn(OrganizationId $organization, RoleId $role, UserId $user, DateTimeImmutable $at): bool;

    /**
     * Take the role the member was given within the organisation; one they hold tenant-wide stays.
     *
     * @return bool Whether they held it there.
     */
    public function unassignIn(OrganizationId $organization, RoleId $role, UserId $user): bool;

    /**
     * The roles the member was given within the organisation alone, by name.
     *
     * @return list<Role>
     */
    public function rolesIn(OrganizationId $organization, UserId $user): array;

    /**
     * Who holds the role, most recently assigned first.
     *
     * @return Page<UserId>
     */
    public function holders(RoleId $role, PageRequest $request): Page;

    /**
     * What the user holds on one API through all their roles together — the one
     * question issuance asks, because a token names one audience. Within an organisation, the roles given there
     * count as well; outside one, the tenant-wide roles alone.
     */
    public function permissionsHeld(
        UserId $user,
        ResourceServerId $resourceServer,
        ?OrganizationId $in = null,
    ): ScopeSet;
}
