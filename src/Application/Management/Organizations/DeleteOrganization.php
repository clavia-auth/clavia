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
use Clavia\Domain\Organization\Event\OrganizationDeleted;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;

/**
 * `DELETE /api/v1/organizations/{organization_id}`: delete an organisation and every membership of it. The people
 * stay, as accounts of the tenant.
 */
final readonly class DeleteOrganization
{
    public function __construct(
        private OrganizationRepository $organizations,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws NotFound
     */
    public function __invoke(OrganizationId $id): void
    {
        $this->transactions->transactional(function () use ($id): void {
            $organization = $this->organizations->lockForChange($id) ?? throw NotFound::of('organization');
            $this->organizations->delete($id);
            $this->events->dispatch(new OrganizationDeleted($organization));
        });
    }
}
