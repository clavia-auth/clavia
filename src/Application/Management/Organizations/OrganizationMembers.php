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
use Clavia\Application\Management\Users\ManagedUser;
use Clavia\Application\Management\Users\ReadUsers;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\Event\MemberAdded;
use Clavia\Domain\Organization\Event\MemberRemoved;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;

/**
 * Who belongs to an organisation: `GET|POST /api/v1/organizations/{organization_id}/members` and
 * `DELETE …/members/{user_id}`.
 *
 * Any person of the tenant may belong, of any connection, and to several organisations. Every change is idempotent
 * (adding a member, or removing a person who is none, changes nothing and records nothing), and refused whole when the
 * organisation or an account it names does not exist, rather than applied in part.
 */
final readonly class OrganizationMembers
{
    public function __construct(
        private OrganizationRepository $organizations,
        private UserRepository $users,
        private ReadUsers $readUsers,
        private TransactionManager $transactions,
        private Clock $clock,
        private DomainEvents $events,
    ) {
    }

    /**
     * @return Page<ManagedUser> Most recently joined first.
     *
     * @throws NotFound
     */
    public function page(OrganizationId $organization, PageRequest $request): Page
    {
        $this->requireOrganization($organization);
        $members = $this->organizations->members($organization, $request);
        $users = [];
        foreach ($members->items as $id) {
            // An account deleted since the page was read takes its membership with it.
            $user = $this->users->find($id);
            if ($user instanceof User) {
                $users[] = $user;
            }
        }

        return new Page($this->readUsers->describeAll($users), $members->total, $members->request);
    }

    /**
     * @param list<UserId> $users
     *
     * @throws NotFound When the organisation or one of the accounts does not exist.
     */
    public function add(OrganizationId $organization, array $users): void
    {
        $this->requireOrganization($organization);
        foreach ($users as $user) {
            $this->requireUser($user);
        }

        $this->transactions->transactional(function () use ($organization, $users): void {
            $now = $this->clock->now();
            foreach ($users as $user) {
                if ($this->organizations->addMember($organization, $user, $now)) {
                    $this->events->dispatch(new MemberAdded($organization, $user));
                }
            }
        });
    }

    /**
     * @throws NotFound When the organisation or the account does not exist.
     */
    public function remove(OrganizationId $organization, UserId $user): void
    {
        $this->requireOrganization($organization);
        $this->requireUser($user);

        $this->transactions->transactional(function () use ($organization, $user): void {
            if ($this->organizations->removeMember($organization, $user)) {
                $this->events->dispatch(new MemberRemoved($organization, $user));
            }
        });
    }

    /** @throws NotFound */
    private function requireOrganization(OrganizationId $organization): void
    {
        if ($this->organizations->find($organization) === null) {
            throw NotFound::of('organization');
        }
    }

    /** @throws NotFound */
    private function requireUser(UserId $user): void
    {
        if ($this->users->find($user) === null) {
            throw NotFound::of('user');
        }
    }
}
