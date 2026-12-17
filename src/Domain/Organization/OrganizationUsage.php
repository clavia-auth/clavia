<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Organization;

/**
 * Whether a client's authorization requests name an organisation (docs/design/multi-tenancy-organisations.md §2, *Who
 * must name one*): an application written for organisations asks for one; an application that is not never sees
 * `org_id`.
 */
enum OrganizationUsage: string
{
    /** The default: the `organization` parameter is refused (`invalid_request`), and no token names one. */
    case Deny = 'deny';
    /** A request may name one; one that names none is for no organisation. */
    case Allow = 'allow';
    /** Every request is for one: a request naming none has the person pick among theirs after signing in. */
    case Require = 'require';
}
