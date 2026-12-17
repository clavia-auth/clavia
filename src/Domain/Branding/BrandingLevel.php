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
 * Who a look on the sign-in pages comes from (docs/design/multi-tenancy-organisations.md §2, *Branding*), in
 * the order a later one wins: Clavia's own look first, then the tenant's, the application's the page serves, and
 * the organisation's the request is for, once a page knows it.
 */
enum BrandingLevel: string
{
    case Tenant = 'tenant';
    case Application = 'application';
    case Organization = 'organization';
}
