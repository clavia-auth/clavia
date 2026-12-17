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

/** A domain no tenant may add: the root domain or a host under it, which only Clavia's own hosts are. `422`. */
final class CustomDomainRefused extends RuntimeException
{
}
