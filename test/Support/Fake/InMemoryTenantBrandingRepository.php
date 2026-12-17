<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\TenantBranding;
use Clavia\Domain\Branding\TenantBrandingRepository;

/** The tenant's look in memory, one per tenant, held to {@see \ClaviaTest\Support\Contract\TenantBrandingRepositoryContract}. */
final class InMemoryTenantBrandingRepository implements TenantBrandingRepository
{
    use TenantPartitioned;
    use LocksInsideATransaction;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['branding', 'logo'];

    /** @var array{0?: TenantBranding} The tenant's values, once saved. */
    private array $branding = [];

    /** @var array{0?: Logo} */
    private array $logo = [];

    #[\Override]
    public function find(): TenantBranding
    {
        $this->partition();
        $values = $this->branding[0] ?? TenantBranding::none();
        $logo = $this->logo[0] ?? null;

        return TenantBranding::restore(
            $values->name,
            $values->accentColor,
            $values->lightBackground,
            $values->darkBackground,
            $logo?->version,
        );
    }

    #[\Override]
    public function lockForChange(): TenantBranding
    {
        $this->partition();
        $this->assertLockable("A tenant's branding");

        return $this->find();
    }

    #[\Override]
    public function save(TenantBranding $branding): void
    {
        $this->partition();
        $this->branding = [$branding];
    }

    #[\Override]
    public function logo(): ?Logo
    {
        $this->partition();

        return $this->logo[0] ?? null;
    }

    #[\Override]
    public function saveLogo(Logo $logo): void
    {
        $this->partition();
        $this->logo = [$logo];
    }

    #[\Override]
    public function deleteLogo(): bool
    {
        $this->partition();
        $had = $this->logo !== [];
        $this->logo = [];

        return $had;
    }
}
