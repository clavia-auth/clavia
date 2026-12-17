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
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Rbac\Event\RoleGiven;
use Clavia\Domain\Rbac\Event\RoleTaken;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\Shared\Clock;

/**
 * The roles a member holds within an organisation (docs/design/multi-tenancy-organisations.md §2):
 * `GET|POST /api/v1/organizations/{organization_id}/members/{user_id}/roles` and `DELETE …/roles/{role_id}`.
 *
 * The tenant's roles, given for that organisation alone: inside it the member holds their tenant-wide roles and these,
 * outside it the tenant-wide ones alone, and leaving it takes these along. Only a member is given any. Every change is
 * idempotent (giving one held there, or taking one not, changes and records nothing), and refused whole when the
 * organisation, the member or a role it names does not exist.
 */
final readonly class OrganizationRoles
{
    public function __construct(
        private OrganizationRepository $organizations,
        private RoleRepository $roles,
        private TransactionManager $transactions,
        private Clock $clock,
        private DomainEvents $events,
    ) {
    }

    /**
     * @return list<Role> The roles given within the organisation, by name.
     *
     * @throws NotFound
     */
    public function of(OrganizationId $organization, UserId $member): array
    {
        $this->requireMember($organization, $member);

        return $this->roles->rolesIn($organization, $member);
    }

    /**
     * @param list<RoleId> $roles
     *
     * @throws NotFound When the organisation, the member or one of the roles does not exist.
     */
    public function give(OrganizationId $organization, UserId $member, array $roles): void
    {
        $this->requireMember($organization, $member);
        foreach ($roles as $role) {
            $this->requireRole($role);
        }

        $this->transactions->transactional(function () use ($organization, $member, $roles): void {
            $now = $this->clock->now();
            foreach ($roles as $role) {
                if ($this->roles->assignIn($organization, $role, $member, $now)) {
                    $this->events->dispatch(new RoleGiven($role, $member, $organization));
                }
            }
        });
    }

    /**
     * @throws NotFound When the organisation, the member or the role does not exist.
     */
    public function take(OrganizationId $organization, UserId $member, RoleId $role): void
    {
        $this->requireMember($organization, $member);
        $this->requireRole($role);

        $this->transactions->transactional(function () use ($organization, $member, $role): void {
            if ($this->roles->unassignIn($organization, $role, $member)) {
                $this->events->dispatch(new RoleTaken($role, $member, $organization));
            }
        });
    }

    /** @throws NotFound */
    private function requireMember(OrganizationId $organization, UserId $member): void
    {
        if ($this->organizations->find($organization) === null) {
            throw NotFound::of('organization');
        }
        if (! $this->organizations->isMember($organization, $member)) {
            throw NotFound::of('member');
        }
    }

    /** @throws NotFound */
    private function requireRole(RoleId $role): void
    {
        if ($this->roles->find($role) === null) {
            throw NotFound::of('role');
        }
    }
}
