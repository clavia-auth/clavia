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
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Shared\InvalidValue;

/**
 * `PUT /api/v1/organizations/{organization_id}/branding/logo`: an organisation's logo on the pages of a request for
 * it. The image is held to {@see Logo}'s rules by its content, whatever the request says.
 */
final readonly class SetOrganizationBrandingLogo
{
    public function __construct(
        private OrganizationBrandingRepository $branding,
        private TenantScope $scope,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws NotFound     When the organisation does not exist.
     * @throws InvalidValue When it is not a PNG, JPEG or WebP image within the bounds.
     */
    public function __invoke(OrganizationId $id, string $image): Logo
    {
        $logo = Logo::fromBytes($image);
        $this->transactions->transactional(function () use ($id, $logo): void {
            $this->branding->lockForChange($id) ?? throw NotFound::of('organization');
            $this->branding->saveLogo($id, $logo);
            $this->events->dispatch(new BrandingChanged($this->scope->current()->id, ['logo'], $id));
        });

        return $logo;
    }
}
