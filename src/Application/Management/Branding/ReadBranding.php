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
use Clavia\Domain\Branding\TenantBranding;
use Clavia\Domain\Branding\TenantBrandingRepository;

/** `GET /api/v1/branding` and `GET /api/v1/branding/logo`: the tenant's look on its sign-in pages. */
final readonly class ReadBranding
{
    public function __construct(private TenantBrandingRepository $branding)
    {
    }

    public function __invoke(): TenantBranding
    {
        return $this->branding->find();
    }

    /** @throws NotFound When the tenant set no logo. */
    public function logo(): Logo
    {
        return $this->branding->logo() ?? throw NotFound::of('logo');
    }
}
