<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Organizations;

use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Organization\Event\OrganizationCreated;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * `POST /api/v1/organizations`: make an organisation in the tenant, with no members.
 */
final readonly class CreateOrganization
{
    public function __construct(
        private OrganizationRepository $organizations,
        private SecretGenerator $secrets,
        private Clock $clock,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws InvalidValue  When the display name is not 1 to 255 characters on one line.
     * @throws AlreadyExists When another organisation has the name.
     */
    public function __invoke(NewOrganization $new): Organization
    {
        $organization = Organization::define(
            OrganizationId::generate($this->secrets),
            $new->name,
            $new->displayName ?? $new->name->value,
            $new->metadata,
            $this->clock->now(),
        );
        $this->transactions->transactional(function () use ($organization): void {
            $this->organizations->save($organization);
            $this->events->dispatch(new OrganizationCreated($organization));
        });

        return $organization;
    }
}
