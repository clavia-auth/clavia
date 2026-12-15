<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Rbac;

/**
 * How many people hold each of some roles, counted together for a page of them
 * ({@see RoleRepository::holderCounts()}): what a list says of each role without reading its holders.
 */
final readonly class HolderCounts
{
    /**
     * @param array<string, int<0, max>> $byRole By role id, for lookup only.
     */
    public function __construct(private array $byRole)
    {
    }

    /**
     * How many hold `$role`: zero for a role nobody holds, or one that was not counted.
     *
     * @return int<0, max>
     */
    public function of(RoleId $role): int
    {
        return $this->byRole[$role->value] ?? 0;
    }
}
