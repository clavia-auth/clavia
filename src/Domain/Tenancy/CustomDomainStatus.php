<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

/**
 * Where a custom domain stands (docs/design/multi-tenancy-organisations.md §5.4): worked out from what
 * {@see CustomDomain} records, never stored.
 */
enum CustomDomainStatus: string
{
    /** Added, its `TXT` record never found: it serves nothing. */
    case Pending = 'pending';

    /** Proven by its `TXT` record: it serves the tenant. */
    case Verified = 'verified';

    /** Its record went missing for {@see CustomDomain::LAPSE_AFTER_DAYS} days: switched off until proven again. */
    case Lapsed = 'lapsed';
}
