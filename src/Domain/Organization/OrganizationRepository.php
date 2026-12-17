<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Organization;

use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use DateTimeImmutable;

/**
 * The organisations of the tenant in scope, and who belongs to them.
 *
 * Storage keeps memberships honest by itself: a membership references the organisation and the account, so deleting
 * either takes its memberships along.
 */
interface OrganizationRepository
{
    public function find(OrganizationId $id): ?Organization;

    /**
     * The organisation, its row locked until the transaction ends, for a change saved whole (#464). Only inside a
     * transaction.
     */
    public function lockForChange(OrganizationId $id): ?Organization;

    public function findByName(OrganizationName $name): ?Organization;

    /**
     * Create the organisation, or replace its name, display name and metadata.
     *
     * @throws AlreadyExists When another organisation has the name.
     */
    public function save(Organization $organization): void;

    /** Remove the organisation, and every membership of it. */
    public function delete(OrganizationId $id): void;

    /**
     * Organisations newest first, searching the name and the display name.
     *
     * @return Page<Organization>
     */
    public function page(PageRequest $request): Page;

    /**
     * Make the person a member. A member already stays one, joined when they first joined.
     *
     * @return bool Whether they joined now.
     */
    public function addMember(OrganizationId $organization, UserId $user, DateTimeImmutable $at): bool;

    /**
     * @return bool Whether they were a member.
     */
    public function removeMember(OrganizationId $organization, UserId $user): bool;

    public function isMember(OrganizationId $organization, UserId $user): bool;

    /**
     * The members, most recently joined first.
     *
     * @return Page<UserId>
     */
    public function members(OrganizationId $organization, PageRequest $request): Page;

    /**
     * The organisations the person belongs to, by name.
     *
     * @return list<Organization>
     */
    public function organizationsOf(UserId $user): array;
}
