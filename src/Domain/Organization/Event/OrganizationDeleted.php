<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Organization\Event;

use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Shared\DomainEvent;

/**
 * An organisation was deleted, and its memberships with it.
 */
final readonly class OrganizationDeleted implements DomainEvent
{
    public function __construct(
        public Organization $organization,
    ) {
    }
}
