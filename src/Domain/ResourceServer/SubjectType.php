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
 * Who a client grant lets the client act as (docs/design/user-grants.md §2).
 *
 * - **Client**: the client itself, with no person behind it, through the Client Credentials grant.
 * - **User**: a person the client acts for, through the authorization code or the device grant. The
 *   grant caps what the client's tokens may carry for them, and lets it in at all on an API whose
 *   {@see UserAccess} is `granted`.
 *
 * Kept apart in every read: a grant to act for people never lets a machine in as itself, and a
 * machine's grant never lets it act for anyone.
 */
enum SubjectType: string
{
    case Client = 'client';
    case User = 'user';
}
