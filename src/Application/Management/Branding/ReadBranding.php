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
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;

/**
 * `GET /api/v1/branding` and `GET /api/v1/branding/logo`: the tenant's look on its sign-in pages; and an
 * organisation's, `GET /api/v1/organizations/{organization_id}/branding` and its logo.
 */
final readonly class ReadBranding
{
    public function __construct(
        private TenantBrandingRepository $branding,
        private OrganizationBrandingRepository $organizationBranding,
        private OrganizationRepository $organizations,
    ) {
    }

    public function __invoke(): Branding
    {
        return $this->branding->find();
    }

    /** @throws NotFound When the tenant set no logo. */
    public function logo(): Logo
    {
        return $this->branding->logo() ?? throw NotFound::of('logo');
    }

    /** @throws NotFound When the tenant has no stylesheet of its own. */
    public function css(): CustomCss
    {
        return $this->branding->css() ?? throw NotFound::of('stylesheet');
    }

    /**
     * The organisation's look and its display name, which is its look's name.
     *
     * @return array{Organization, Branding}
     *
     * @throws NotFound When the organisation does not exist.
     */
    public function organization(OrganizationId $id): array
    {
        $organization = $this->organizations->find($id) ?? throw NotFound::of('organization');

        return [$organization, $this->organizationBranding->find($id)];
    }

    /** @throws NotFound When the organisation does not exist, or set no logo. */
    public function organizationLogo(OrganizationId $id): Logo
    {
        return $this->organizationBranding->logo($id) ?? throw NotFound::of('logo');
    }
}
