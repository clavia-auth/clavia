<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Branding;

use Clavia\Application\Clients\VettedClients;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Branding\BrandingLevel;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\EffectiveBranding;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\Look;
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientLogo;
use Clavia\Domain\Client\ClientLogoRepository;
use Clavia\Domain\Client\ClientRepository;

/**
 * The look of the sign-in pages, and the files behind it: the tenant's (docs/design/multi-tenancy-organisations.md
 * §2, *Branding*), the application's whose request a page serves (#25), and the organisation's the request is for,
 * each winning over the one before value by value ({@see EffectiveBranding}). Read only; a page names its
 * application and its organisation through the request it holds.
 *
 * No application's look for an application nobody vetted (docs/design/open-client-registration.md §5.3): the
 * login page is where a password is typed, and a name nobody checked above it is the phishing page this server
 * would be hosting. Its pages wear the tenant's look, which the tenant's operators set.
 */
final readonly class DescribeBranding
{
    public function __construct(
        private ClientRepository $clients,
        private ClientLogoRepository $logos,
        private VettedClients $vetted,
        private TenantBrandingRepository $tenantBranding,
        private OrganizationBrandingRepository $organizationBranding,
        private OrganizationRepository $organizations,
        private TenantScope $scope,
    ) {
    }

    /** The application's look; null for an application that does not exist (any more), or that nobody vetted. */
    public function __invoke(ClientId $clientId): ?ApplicationBranding
    {
        $client = $this->vetted->isVetted($clientId) ? $this->clients->find($clientId) : null;

        return $client === null ? null : new ApplicationBranding(
            $client->id,
            $client->name,
            $client->accentColor,
            $this->logos->versionOf($client->id),
        );
    }

    /**
     * What a page wears: the tenant's look, the application's when the page serves one that has a look, and the
     * organisation's when the request names one.
     */
    public function page(?ClientId $application, ?OrganizationId $organization = null): EffectiveBranding
    {
        $levels = [Look::ofTenant($this->tenant())];
        $branding = $application === null ? null : $this($application);
        if ($branding !== null) {
            /** @var non-empty-string|null $style What the application's stylesheet is named by: its colour. */
            $style = $branding->accentColor === null ? null : substr($branding->accentColor->hex, 1);
            $levels[] = new Look(
                BrandingLevel::Application,
                $branding->clientId->value,
                $branding->name === '' ? null : $branding->name,
                $branding->logoVersion,
                $style,
            );
        }

        $named = $organization === null ? null : $this->organizations->find($organization);
        if ($named !== null) {
            $levels[] = Look::ofOrganization($named, $this->organizationBranding->find($named->id));
        }

        return EffectiveBranding::of(...$levels);
    }

    /** An organisation's look, for its stylesheet. */
    public function organization(OrganizationId $organization): Branding
    {
        return $this->organizationBranding->find($organization);
    }

    public function organizationLogo(OrganizationId $organization): ?Logo
    {
        return $this->organizationBranding->logo($organization);
    }

    /**
     * The look of the tenant in scope; Clavia's own outside any, where a page names no tenant (an error page for a
     * host no tenant has).
     */
    public function tenant(): Branding
    {
        return $this->scope->entered() === null ? Branding::none() : $this->tenantBranding->find();
    }

    /** The tenant's own stylesheet, as it is served. */
    public function tenantCss(): ?CustomCss
    {
        return $this->scope->entered() === null ? null : $this->tenantBranding->css();
    }

    public function tenantLogo(): ?Logo
    {
        return $this->scope->entered() === null ? null : $this->tenantBranding->logo();
    }

    public function logo(ClientId $clientId): ?ClientLogo
    {
        return $this->logos->find($clientId);
    }
}
