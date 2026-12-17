<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Branding;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Branding\Event\BrandingChanged;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Organization\OrganizationId;

/** `DELETE /api/v1/organizations/{organization_id}/branding/logo`: its pages fall back to the next level's logo. */
final readonly class RemoveOrganizationBrandingLogo
{
    public function __construct(
        private OrganizationBrandingRepository $branding,
        private TenantScope $scope,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /** @throws NotFound When the organisation does not exist, or set no logo. */
    public function __invoke(OrganizationId $id): void
    {
        $this->transactions->transactional(function () use ($id): void {
            if (! $this->branding->deleteLogo($id)) {
                throw NotFound::of('logo');
            }
            $this->events->dispatch(new BrandingChanged($this->scope->current()->id, ['logo'], $id));
        });
    }
}
