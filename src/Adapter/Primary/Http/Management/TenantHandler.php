<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Tenancy\DeleteTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\RenameTenant;
use Clavia\Domain\Tenancy\TenantId;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET|PATCH|DELETE /api/v1/tenants/{tenant_id}` (`getTenant`, `updateTenant`, `deleteTenant`), on the system
 * tenant's management host alone. Deleting asks `confirm=delete`, which the contract requires; the system
 * tenant is `409`.
 */
final readonly class TenantHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadTenants $read,
        private RenameTenant $rename,
        private DeleteTenant $delete,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $id = TenantId::fromString($management->path('tenant_id'));

        return match ($request->getMethod()) {
            RequestMethodInterface::METHOD_GET => $this->responder->json(
                ManagementViews::tenant($this->read->one($id)),
            ),
            RequestMethodInterface::METHOD_PATCH => $this->responder->json(ManagementViews::tenant(($this->rename)(
                $id,
                $management->body->string('name') ?? throw new LogicException("The contract requires 'name'."),
            ))),
            RequestMethodInterface::METHOD_DELETE => $this->deleted($id),
            default => throw new LogicException('Routed with a method the handler does not serve.'),
        };
    }

    private function deleted(TenantId $id): ResponseInterface
    {
        ($this->delete)($id);

        return $this->responder->noContent();
    }
}
