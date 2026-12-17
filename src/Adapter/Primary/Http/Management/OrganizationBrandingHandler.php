<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Branding\ReadBranding;
use Clavia\Application\Management\Branding\UpdateOrganizationBranding;
use Clavia\Domain\Organization\OrganizationId;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET | PATCH /api/v1/organizations/{organization_id}/branding` (`getOrganizationBranding`,
 * `updateOrganizationBranding`): an organisation's look on the pages of a request for it.
 */
final readonly class OrganizationBrandingHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadBranding $read,
        private UpdateOrganizationBranding $update,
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
                return $this->responder->json(ManagementViews::organizationBranding(...$this->read->organization($id)));
            case RequestMethodInterface::METHOD_PATCH:
                try {
                    $changes = BrandingFields::changes($management->body);
                } catch (FieldRefused $refused) {
                    return $this->responder->problem(OrganizationFields::problem($refused));
                }
                ($this->update)($id, $changes);

                return $this->responder->json(ManagementViews::organizationBranding(...$this->read->organization($id)));
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
