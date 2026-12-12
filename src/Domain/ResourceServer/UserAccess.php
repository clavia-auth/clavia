<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\ResourceServer;

/**
 * Which applications may ask an API for a token on a person's behalf (docs/design/user-grants.md §2).
 *
 * - **All** (the default): every application that may otherwise name the API, as before user grants.
 *   User grants on the API are kept but not read, so they can be prepared before a switch.
 * - **Granted**: only the applications holding a user grant on the API, each up to its grant.
 *
 * Machines need no such policy: without a client grant they get no token at all.
 */
enum UserAccess: string
{
    case All = 'all';
    case Granted = 'granted';
}
