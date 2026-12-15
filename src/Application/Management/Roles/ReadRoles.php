<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Roles;

use Clavia\Application\Management\NotFound;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;

/**
 * `GET /api/v1/roles` and `GET /api/v1/roles/{role_id}`.
 */
final readonly class ReadRoles
{
    public function __construct(
        private RoleRepository $roles,
        private RolePermissions $permissions,
    ) {
    }

    /**
     * A page of roles, each with how many hold it: one count for the page, never the holders read.
     *
     * @param list<RoleId>|null     $ids            Only the roles among these (`ids=`): naming the roles a list of
     *                                              ids points at in one request.
     * @param ResourceServerId|null $resourceServer Only the roles granting a permission on this API
     *                                              (`resource_server=`): who loses access when it, or one of its
     *                                              permissions, goes.
     *
     * @return Page<ListedRole>
     */
    public function page(PageRequest $request, ?array $ids = null, ?ResourceServerId $resourceServer = null): Page
    {
        $page = $this->roles->page($request, $ids, $resourceServer);
        $counts = $this->roles->holderCounts(array_map(static fn (Role $role): RoleId => $role->id, $page->items));

        return new Page(
            array_map(
                static fn (Role $role): ListedRole => new ListedRole($role, $counts->of($role->id)),
                $page->items,
            ),
            $page->total,
            $page->request,
        );
    }

    /**
     * Every role, by name: for the shell.
     *
     * @return list<Role>
     */
    public function all(): array
    {
        return $this->roles->all();
    }

    /**
     * @throws NotFound
     */
    public function one(RoleId $id): DescribedRole
    {
        return $this->describe($this->roles->find($id) ?? throw NotFound::of('role'));
    }

    public function describe(Role $role): DescribedRole
    {
        return new DescribedRole(
            $role,
            $this->permissions->describe($role->permissions),
            $this->roles->holderCounts([$role->id])->of($role->id),
        );
    }
}
