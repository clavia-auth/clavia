<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy\CustomDomains;

use RuntimeException;

/**
 * The domain's `TXT` record was not found holding its challenge, when its operators asked to verify it: nothing
 * changed. `409`, the domain's state, not the request, being at fault.
 */
final class CustomDomainNotProven extends RuntimeException
{
}
