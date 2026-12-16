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

/** No dashboard client can be registered: `CLAVIA_DASHBOARD_JWKS_URI` names no keys for it to authenticate by. */
final class DashboardClientDeclined extends LogicException
{
    public function __construct()
    {
        parent::__construct(
            'Set CLAVIA_DASHBOARD_JWKS_URI to where the dashboard publishes its keys: its clients authenticate '
            . 'by them.',
        );
    }
}
