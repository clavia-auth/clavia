<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Rbac\Event;

use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Shared\DomainEvent;

/**
 * Somebody was given a role they did not hold: everywhere in the tenant, or within one organisation
 * (docs/design/multi-tenancy-organisations.md §2), where they hold it as well as their tenant-wide roles.
 */
final readonly class RoleGiven implements DomainEvent
{
    public function __construct(
        public RoleId $roleId,
        public UserId $userId,
        public ?OrganizationId $organizationId = null,
    ) {
    }
}
