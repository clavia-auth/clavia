<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Organizations;

use Clavia\Application\Management\NotFound;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;

/**
 * `GET /api/v1/organizations`, `GET …/{organization_id}`, and `GET /api/v1/users/{user_id}/organizations`: the
 * tenant's organisations, one of them, and those a person belongs to.
 */
final readonly class ReadOrganizations
{
    public function __construct(
        private OrganizationRepository $organizations,
        private UserRepository $users,
    ) {
    }

    /** @return Page<Organization> Newest first, searching the name and the display name. */
    public function page(PageRequest $request): Page
    {
        return $this->organizations->page($request);
    }

    /**
     * @throws NotFound
     */
    public function one(OrganizationId $id): Organization
    {
        return $this->organizations->find($id) ?? throw NotFound::of('organization');
    }

    /**
     * @return list<Organization> By name.
     *
     * @throws NotFound When the account does not exist.
     */
    public function of(UserId $user): array
    {
        if ($this->users->find($user) === null) {
            throw NotFound::of('user');
        }

        return $this->organizations->organizationsOf($user);
    }
}
