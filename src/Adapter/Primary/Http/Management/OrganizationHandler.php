<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Organizations\DeleteOrganization;
use Clavia\Application\Management\Organizations\OrganizationChanges;
use Clavia\Application\Management\Organizations\ReadOrganizations;
use Clavia\Application\Management\Organizations\UpdateOrganization;
use Clavia\Domain\Organization\OrganizationId;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `/api/v1/organizations/{organization_id}`: `GET` (`getOrganization`), `PATCH` (`updateOrganization`),
 * `DELETE` (`deleteOrganization`).
 */
final readonly class OrganizationHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadOrganizations $read,
        private UpdateOrganization $update,
        private DeleteOrganization $delete,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $id = OrganizationId::fromString($management->path('organization_id'));

        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_GET:
                return $this->responder->json(ManagementViews::organization($this->read->one($id)));
            case RequestMethodInterface::METHOD_PATCH:
                $body = $management->body;
                try {
                    $changes = new OrganizationChanges(
                        OrganizationFields::name($body),
                        $body->string('display_name'),
                        OrganizationFields::metadata($body),
                    );
                } catch (FieldRefused $refused) {
                    return $this->responder->problem(OrganizationFields::problem($refused));
                }

                return $this->responder->json(ManagementViews::organization(($this->update)($id, $changes)));
            case RequestMethodInterface::METHOD_DELETE:
                ($this->delete)($id);

                return $this->responder->noContent();
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
