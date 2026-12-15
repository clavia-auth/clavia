<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use RuntimeException;

/**
 * The application connected as a role that row-level security does not bind: a superuser, a `BYPASSRLS`
 * role or the tables' owner (docs/design/multi-tenancy.md §2, §7 rule 3). Refused at the first statement,
 * before any row is read: the tenants' isolation would otherwise rest on the queries alone.
 */
final class RowSecurityBypassed extends RuntimeException
{
}
