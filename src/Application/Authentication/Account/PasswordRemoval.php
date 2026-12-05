<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Account;

/**
 * What became of a request to remove the account's password ({@see RemovePassword}).
 */
enum PasswordRemoval
{
    /** Removed: the account signs in with its passkeys. */
    case Removed;
    /** Kept: the account cannot do without it (§5.5, steps 1 and 2). */
    case Kept;
}
