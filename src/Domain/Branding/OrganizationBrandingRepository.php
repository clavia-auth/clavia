<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

use Clavia\Domain\Organization\OrganizationId;

/**
 * The looks of the tenant's organisations, and their logos: one each per organisation, gone with it. Its name is
 * never kept here: an organisation's is its display name.
 */
interface OrganizationBrandingRepository
{
    /** The organisation's look, its logo's version included; Clavia's own when it set nothing, or does not exist. */
    public function find(OrganizationId $organization): Branding;

    /**
     * The organisation's look, held until the transaction ends, so a change is saved on it as it is then; null when
     * the organisation does not exist. Only inside a transaction.
     */
    public function lockForChange(OrganizationId $organization): ?Branding;

    /** The colours; the logo is saved apart. The organisation must have been locked first. */
    public function save(OrganizationId $organization, Branding $branding): void;

    public function logo(OrganizationId $organization): ?Logo;

    /** The organisation must have been locked first. */
    public function saveLogo(OrganizationId $organization, Logo $logo): void;

    /** @return bool Whether there was one. */
    public function deleteLogo(OrganizationId $organization): bool;
}
