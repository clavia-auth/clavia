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
 * Work asked which tenant it belongs to outside any tenant's scope: the edge that started it did
 * not enter one. A programming error, and refused rather than answered with a default tenant.
 */
final class NoTenantInScope extends LogicException
{
    public function __construct()
    {
        parent::__construct('No tenant is in scope.');
    }
}
