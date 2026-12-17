<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Roles\ReadEffectivePermissions;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationId;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /api/v1/users/{user_id}/permissions` (`listUserPermissions`): everything an account
 * holds through its roles, and which roles grant each; within the organisation `organization` names,
 * the roles given there as well.
 */
final readonly class UserPermissionsHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadEffectivePermissions $read,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $user = UserId::fromString($management->path('user_id'));
        /** @var mixed $organization The contract has held it to an organisation id's form. */
        $organization = $management->query('organization');

        return $this->responder->jsonList(array_map(
            ManagementViews::effectivePermission(...),
            ($this->read)($user, is_string($organization) ? OrganizationId::fromString($organization) : null),
        ));
    }
}
