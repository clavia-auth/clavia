<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy\Event;

use Clavia\Domain\Shared\DomainEvent;
use Clavia\Domain\Tenancy\CustomDomain;

/**
 * A verified custom domain's record was missing for seven days: it was switched off, and serves nothing. Recorded
 * in the tenant's trail (docs/design/multi-tenancy-organisations.md §5.4).
 */
final readonly class CustomDomainLapsed implements DomainEvent
{
    public function __construct(public CustomDomain $domain)
    {
    }
}
