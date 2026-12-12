<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\ClientGrants\RemoveClientGrant;
use Clavia\Application\Management\ClientGrants\SetClientGrant;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\Shared\Scope;
use Clavia\Domain\Shared\ScopeSet;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * One client grant, written by a person (docs/design/client-grants.md §5.1, §5.2):
 * `PUT /api/v1/clients/{client_id}/grants/{resource_server_id}` (`setClientGrant`) replaces it and answers
 * it, `DELETE` (`removeClientGrant`) removes it. The same under `user-grants` (`setClientUserGrant`,
 * `removeClientUserGrant`) for a user grant (docs/design/user-grants.md §5.3).
 */
final readonly class ClientGrantHandler implements RequestHandlerInterface
{
    public function __construct(
        private SetClientGrant $set,
        private RemoveClientGrant $remove,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $client = ClientId::fromString($management->path('client_id'));
        $api = ResourceServerId::fromString($management->path('resource_server_id'));
        $subject = GrantSubject::of($management);

        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_PUT:
                $scopes = $management->body->strings('scopes')
                    ??
                throw new LogicException("The contract requires 'scopes'.");

                return $this->responder->json(ManagementViews::clientGrant(($this->set)(
                    $management->caller,
                    $client,
                    $api,
                    ScopeSet::of(...array_map(Scope::fromString(...), $scopes)),
                    $subject,
                )));
            case RequestMethodInterface::METHOD_DELETE:
                ($this->remove)($management->caller, $client, $api, $subject);

                return $this->responder->noContent();
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
