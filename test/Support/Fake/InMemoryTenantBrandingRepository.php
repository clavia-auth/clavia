<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\TenantBrandingRepository;

/** The tenant's look in memory, one per tenant, held to {@see \ClaviaTest\Support\Contract\TenantBrandingRepositoryContract}. */
final class InMemoryTenantBrandingRepository implements TenantBrandingRepository
{
    use TenantPartitioned;
    use LocksInsideATransaction;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['branding', 'logo', 'css'];

    /** @var array{0?: Branding} The tenant's values, once saved. */
    private array $branding = [];

    /** @var array{0?: Logo} */
    private array $logo = [];

    /** @var array{0?: CustomCss} */
    private array $css = [];

    #[\Override]
    public function find(): Branding
    {
        $this->partition();
        $values = $this->branding[0] ?? Branding::none();
        $logo = $this->logo[0] ?? null;

        return Branding::restore(
            $values->name,
            $values->accentColor,
            $values->lightBackground,
            $values->darkBackground,
            $logo?->version,
            ($this->css[0] ?? null)?->version,
        );
    }

    #[\Override]
    public function lockForChange(): Branding
    {
        $this->partition();
        $this->assertLockable("A tenant's branding");

        return $this->find();
    }

    #[\Override]
    public function save(Branding $branding): void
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

    #[\Override]
    public function css(): ?CustomCss
    {
        $this->partition();

        return $this->css[0] ?? null;
    }

    #[\Override]
    public function saveCss(?CustomCss $css): void
    {
        $this->partition();
        $this->css = $css === null ? [] : [$css];
    }
}
