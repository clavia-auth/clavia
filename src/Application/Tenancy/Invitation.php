<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

/** How the administrator of a new tenant was invited: by mail, once the tenant was committed. */
enum Invitation: string
{
    case Sent = 'sent';
    /** Not sent (no mail backend, the send limit, a failure): the tenant's own API sends it again. */
    case Failed = 'failed';
}
