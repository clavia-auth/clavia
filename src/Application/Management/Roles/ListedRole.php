<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Roles;

use Clavia\Domain\Rbac\Role;

/**
 * A role in `GET /api/v1/roles`, with how many people hold it.
 */
final readonly class ListedRole
{
    /**
     * @param int<0, max> $userCount Everybody who holds it, by hand or through a group, deactivated accounts included.
     */
    public function __construct(
        public Role $role,
        public int $userCount,
    ) {
    }
}
