<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;

/**
 * Organisations' looks in memory, held to {@see \ClaviaTest\Support\Contract\OrganizationBrandingRepositoryContract}:
 * an organisation's look is there while the organisation is, as the cascade keeps it.
 */
final class InMemoryOrganizationBrandingRepository implements OrganizationBrandingRepository
{
    use TenantPartitioned;
    use LocksInsideATransaction;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['looks', 'logos'];

    /** @var array<string, Branding> By organisation. */
    private array $looks = [];

    /** @var array<string, Logo> By organisation. */
    private array $logos = [];

    public function __construct(private readonly OrganizationRepository $organizations)
    {
    }

    #[\Override]
    public function find(OrganizationId $organization): Branding
    {
        $this->partition();
        if ($this->organizations->find($organization) === null) {
            return Branding::none();
        }
        $values = $this->looks[$organization->value] ?? Branding::none();

        return Branding::restore(
            null,
            $values->accentColor,
            $values->lightBackground,
            $values->darkBackground,
            ($this->logos[$organization->value] ?? null)?->version,
        );
    }

    #[\Override]
    public function lockForChange(OrganizationId $organization): ?Branding
    {
        $this->partition();
        $this->assertLockable("An organization's branding");

        return $this->organizations->find($organization) === null ? null : $this->find($organization);
    }

    #[\Override]
    public function save(OrganizationId $organization, Branding $branding): void
    {
        $this->partition();
        if ($this->organizations->find($organization) !== null) {
            $this->looks[$organization->value] = $branding;
        }
    }

    #[\Override]
    public function logo(OrganizationId $organization): ?Logo
    {
        $this->partition();

        return $this->organizations->find($organization) === null ? null : ($this->logos[$organization->value] ?? null);
    }

    #[\Override]
    public function saveLogo(OrganizationId $organization, Logo $logo): void
    {
        $this->partition();
        if ($this->organizations->find($organization) !== null) {
            $this->logos[$organization->value] = $logo;
        }
    }

    #[\Override]
    public function deleteLogo(OrganizationId $organization): bool
    {
        $this->partition();
        $had = $this->logo($organization) !== null;
        unset($this->logos[$organization->value]);

        return $had;
    }
}
