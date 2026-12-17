<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\ManagementPermission;
use Clavia\Application\Management\Organizations\OrganizationMembers;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationId;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Who belongs to an organisation: `GET /api/v1/organizations/{organization_id}/members`
 * (`listOrganizationMembers`, which also needs `read:users`: it shows the accounts), `POST` to add some people
 * (`addOrganizationMembers`), and
 * `DELETE …/members/{user_id}` to remove one (`removeOrganizationMember`).
 */
final readonly class OrganizationMembersHandler implements RequestHandlerInterface
{
    public function __construct(
        private OrganizationMembers $members,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $organization = OrganizationId::fromString($management->path('organization_id'));

        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_GET:
                // The members are accounts, as the users' list shows them: reading them is reading users, so a token
                // that may see the organisations alone does not read the people in them.
                $management->caller->require(ManagementPermission::ReadUsers);

                return $this->responder->json(ManagementViews::page(
                    $this->members->page($organization, Paging::fromRequest($management)),
                    ManagementViews::user(...),
                ));
            case RequestMethodInterface::METHOD_POST:
                $this->members->add($organization, RoleFields::userIds($management->body));

                return $this->responder->noContent();
            case RequestMethodInterface::METHOD_DELETE:
                $this->members->remove($organization, UserId::fromString($management->path('user_id')));

                return $this->responder->noContent();
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
