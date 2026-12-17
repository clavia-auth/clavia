<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Organizations\CreateOrganization;
use Clavia\Application\Management\Organizations\NewOrganization;
use Clavia\Application\Management\Organizations\ReadOrganizations;
use Clavia\Domain\Organization\OrganizationMetadata;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `/api/v1/organizations`: `GET` lists the tenant's organisations (`listOrganizations`), `POST` makes one
 * (`createOrganization`).
 */
final readonly class OrganizationsHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadOrganizations $read,
        private CreateOrganization $create,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);

        return match ($request->getMethod()) {
            RequestMethodInterface::METHOD_GET => $this->responder->json(ManagementViews::page(
                $this->read->page(Paging::fromRequest($management)),
                ManagementViews::organization(...),
            )),
            RequestMethodInterface::METHOD_POST => $this->create($management->body),
            default => throw new LogicException('Routed with a method the handler does not serve.'),
        };
    }

    private function create(JsonObject $body): ResponseInterface
    {
        try {
            $name = OrganizationFields::name($body) ?? throw new LogicException("The contract requires 'name'.");
            $metadata = OrganizationFields::metadata($body) ?? OrganizationMetadata::empty();
        } catch (FieldRefused $refused) {
            return $this->responder->problem(OrganizationFields::problem($refused));
        }
        $organization = ($this->create)(new NewOrganization($name, $body->string('display_name'), $metadata));

        return $this->responder->created(
            ManagementViews::organization($organization),
            '/api/v1/organizations/' . $organization->id->value,
        );
    }
}
