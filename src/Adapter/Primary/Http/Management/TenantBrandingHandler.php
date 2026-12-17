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
use Clavia\Application\Management\Branding\UpdateBranding;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET | PATCH /api/v1/branding` (`getBranding`, `updateBranding`): the tenant's look on its sign-in pages. A
 * value the domain refuses is a `422` pointing at its member, naming the rule broken and never the value.
 */
final readonly class TenantBrandingHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadBranding $read,
        private UpdateBranding $update,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_GET:
                return $this->responder->json(ManagementViews::branding(($this->read)()));
            case RequestMethodInterface::METHOD_PATCH:
                try {
                    $changes = BrandingFields::changes(ManagementRequest::of($request)->body);
                } catch (FieldRefused $refused) {
                    return $this->responder->problem(OrganizationFields::problem($refused));
                }

                return $this->responder->json(ManagementViews::branding(($this->update)($changes)));
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
