<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Organizations\OrganizationRoles;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Rbac\RoleId;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * The roles a member holds within an organisation:
 * `GET /api/v1/organizations/{organization_id}/members/{user_id}/roles` (`listOrganizationMemberRoles`), `POST` to
 * give some (`assignOrganizationMemberRoles`), and `DELETE …/{role_id}` to take one
 * (`unassignOrganizationMemberRole`).
 */
final readonly class OrganizationMemberRolesHandler implements RequestHandlerInterface
{
    public function __construct(
        private OrganizationRoles $roles,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $organization = OrganizationId::fromString($management->path('organization_id'));
        $member = UserId::fromString($management->path('user_id'));

        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_GET:
                return $this->responder->jsonList(
                    array_map(ManagementViews::role(...), $this->roles->of($organization, $member)),
                );
            case RequestMethodInterface::METHOD_POST:
                $this->roles->give($organization, $member, RoleFields::roleIds($management->body));

                return $this->responder->noContent();
            case RequestMethodInterface::METHOD_DELETE:
                $this->roles->take($organization, $member, RoleId::fromString($management->path('role_id')));

                return $this->responder->noContent();
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
