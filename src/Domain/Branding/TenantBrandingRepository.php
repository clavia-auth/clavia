<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

/**
 * The look of the tenant in scope, and its logo: one each per tenant, read and written in its scope alone.
 */
interface TenantBrandingRepository
{
    /** The tenant's look, its logo's version included; Clavia's own when it set nothing. */
    public function find(): Branding;

    /**
     * The tenant's look, held until the transaction ends, so a change is saved on it as it is then. Only inside a
     * transaction.
     */
    public function lockForChange(): Branding;

    /** The values; the logo is saved apart. */
    public function save(Branding $branding): void;

    public function logo(): ?Logo;

    public function saveLogo(Logo $logo): void;

    /** @return bool Whether there was one. */
    public function deleteLogo(): bool;

    /** The tenant's own stylesheet, as it is served. */
    public function css(): ?CustomCss;

    /** Its own stylesheet, or none. */
    public function saveCss(?CustomCss $css): void;
}
