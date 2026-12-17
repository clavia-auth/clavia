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
 * A role was taken from somebody: everywhere in the tenant, or within the one organisation it was given in.
 */
final readonly class RoleTaken implements DomainEvent
{
    public function __construct(
        public RoleId $roleId,
        public UserId $userId,
        public ?OrganizationId $organizationId = null,
    ) {
    }
}
