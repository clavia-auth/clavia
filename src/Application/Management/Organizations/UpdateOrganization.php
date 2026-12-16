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
use Clavia\Domain\Organization\Event\OrganizationChanged;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\InvalidValue;

/**
 * `PATCH /api/v1/organizations/{organization_id}`: rename an organisation, change its display name, or replace its
 * metadata whole. Its id, which tokens carry, never changes.
 */
final readonly class UpdateOrganization
{
    public function __construct(
        private OrganizationRepository $organizations,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws NotFound
     * @throws InvalidValue
     * @throws AlreadyExists When another organisation has the new name.
     */
    public function __invoke(OrganizationId $id, OrganizationChanges $changes): Organization
    {
        return $this->transactions->transactional(fn (): Organization => $this->update($id, $changes));
    }

    private function update(OrganizationId $id, OrganizationChanges $changes): Organization
    {
        // The organisation as it is now, its row locked (#464): another change saved meanwhile is kept.
        $before = $this->organizations->lockForChange($id) ?? throw NotFound::of('organization');
        $organization = $before;
        if ($changes->name !== null) {
            $organization = $organization->renamed($changes->name);
        }
        if ($changes->displayName !== null) {
            $organization = $organization->displayedAs($changes->displayName);
        }
        if ($changes->metadata !== null) {
            $organization = $organization->withMetadata($changes->metadata);
        }
        $changed = array_keys(array_filter([
            'name' => ! $organization->name->equals($before->name),
            'display_name' => $organization->displayName !== $before->displayName,
            'metadata' => ! $organization->metadata->equals($before->metadata),
        ]));
        if ($changed !== []) {
            $this->organizations->save($organization);
            $this->events->dispatch(new OrganizationChanged($id, $changed));
        }

        return $organization;
    }
}
