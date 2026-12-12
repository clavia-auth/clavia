<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Domain\ResourceServer\SubjectType;

/**
 * Which kind of client grant a grants route is about, from its operation: the `user-grants` operations are
 * about user grants (docs/design/user-grants.md §6), every other one about a machine's own.
 */
final class GrantSubject
{
    private const array USER_OPERATIONS = [
        'listClientUserGrants',
        'setClientUserGrant',
        'removeClientUserGrant',
        'listResourceServerUserGrants',
    ];

    public static function of(ManagementRequest $request): SubjectType
    {
        return in_array($request->validated->operation->operationId, self::USER_OPERATIONS, true)
            ? SubjectType::User
            : SubjectType::Client;
    }
}
