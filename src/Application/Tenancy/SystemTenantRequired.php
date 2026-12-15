<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use LogicException;

/**
 * The tenants' lifecycle is managed from the system tenant's scope alone (docs/design/multi-tenancy.md §2,
 * §5.3): another tenant has no such operation. The Management API answers `404` there before any use case
 * is reached; the console refuses `--tenant` with this.
 */
final class SystemTenantRequired extends LogicException
{
    public function __construct()
    {
        parent::__construct('Tenants are managed from the system tenant alone: run this without --tenant.');
    }
}
