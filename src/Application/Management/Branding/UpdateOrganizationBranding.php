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
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\Event\BrandingChanged;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Organization\OrganizationId;

/**
 * `PATCH /api/v1/organizations/{organization_id}/branding`: an organisation's accent colour and page backgrounds on
 * the pages of a request for it, changed on its look as it is then (held, with the organisation, until the change is
 * saved), and announced by the values that moved. Its name is its display name, changed with the organisation.
 */
final readonly class UpdateOrganizationBranding
{
    public function __construct(
        private OrganizationBrandingRepository $branding,
        private TenantScope $scope,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /** @throws NotFound When the organisation does not exist. */
    public function __invoke(OrganizationId $id, BrandingChanges $changes): Branding
    {
        return $this->transactions->transactional(function () use ($id, $changes): Branding {
            $current = $this->branding->lockForChange($id) ?? throw NotFound::of('organization');
            $changed = $current;
            if ($changes->changesAccentColor) {
                $changed = $changed->withAccentColor($changes->accentColor);
            }
            if ($changes->changesLightBackground) {
                $changed = $changed->withBackground(ColorScheme::Light, $changes->lightBackground);
            }
            if ($changes->changesDarkBackground) {
                $changed = $changed->withBackground(ColorScheme::Dark, $changes->darkBackground);
            }
            $fields = $changed->differences($current);
            if ($fields === []) {
                return $current;
            }
            $this->branding->save($id, $changed);
            $this->events->dispatch(new BrandingChanged($this->scope->current()->id, $fields, $id));

            return $changed;
        });
    }
}
