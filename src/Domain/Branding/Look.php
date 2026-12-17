<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

use Clavia\Domain\Organization\Organization;

/**
 * One level's look, as a page names it: its name, and the versions of its logo and its stylesheet, each null
 * where the level sets none.
 */
final readonly class Look
{
    /**
     * @param string                $owner        Whose files they are within the level: the application's client
     *                                            id, the organisation's id; empty for the tenant, which the page's
     *                                            host names.
     * @param non-empty-string|null $logoVersion
     * @param non-empty-string|null $styleVersion
     * @param non-empty-string|null $customCssVersion The tenant's own stylesheet's; no other level has one.
     */
    public function __construct(
        public BrandingLevel $level,
        public string $owner,
        public ?string $name,
        public ?string $logoVersion,
        public ?string $styleVersion,
        public ?string $customCssVersion = null,
    ) {
    }

    /** An organisation's look: its display name, and its colours and logo. */
    public static function ofOrganization(Organization $organization, Branding $branding): self
    {
        return new self(
            BrandingLevel::Organization,
            $organization->id->value,
            $organization->displayName,
            $branding->logoVersion,
            $branding->styleVersion(),
        );
    }

    public static function ofTenant(Branding $branding): self
    {
        return new self(
            BrandingLevel::Tenant,
            '',
            $branding->name?->value,
            $branding->logoVersion,
            $branding->styleVersion(),
            $branding->cssVersion,
        );
    }
}
