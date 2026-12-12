<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\ClientGrants\ReadClientGrants;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * A client's grants, `GET /api/v1/clients/{client_id}/grants` (`listClientGrants`), and the grants on an
 * API, `GET /api/v1/resource-servers/{resource_server_id}/grants` (`listResourceServerGrants`): which the
 * route is, its path parameter says. The same under `user-grants` (`listClientUserGrants`,
 * `listResourceServerUserGrants`) for user grants (docs/design/user-grants.md §6).
 */
final readonly class ClientGrantsHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadClientGrants $grants,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $paging = Paging::fromRequest($management);
        $subject = GrantSubject::of($management);

        return $this->responder->json(ManagementViews::page(
            $management->hasPath('client_id')
                ? $this->grants->ofClient(ClientId::fromString($management->path('client_id')), $paging, $subject)
                : $this->grants->onResourceServer(
                    ResourceServerId::fromString($management->path('resource_server_id')),
                    $paging,
                    $subject,
                ),
            ManagementViews::clientGrant(...),
        ));
    }
}
