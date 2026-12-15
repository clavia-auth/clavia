<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Adapter\Primary\Http\Shared\ClientAddress;
use Clavia\Application\Tenancy\CreateTenant;
use Clavia\Application\Tenancy\DescribedTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantSlug;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /api/v1/tenants` (`listTenants`) and `POST /api/v1/tenants` (`createTenant`), on the system tenant's
 * management host alone (docs/design/multi-tenancy.md §6.1). A new tenant comes back with its bootstrap
 * client's secret, this once, and whether its administrator was invited.
 */
final readonly class TenantsHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadTenants $read,
        private CreateTenant $create,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);

        return match ($request->getMethod()) {
            RequestMethodInterface::METHOD_GET => $this->responder->json(ManagementViews::page(
                $this->read->page(
                    Paging::fromRequest($management),
                    Paging::ids($management, TenantId::fromString(...)),
                ),
                ManagementViews::tenant(...),
            )),
            RequestMethodInterface::METHOD_POST => $this->create($management->body, ClientAddress::of($request)),
            default => throw new LogicException('Routed with a method the handler does not serve.'),
        };
    }

    private function create(JsonObject $body, string $clientAddress): ResponseInterface
    {
        $slug = $body->string('slug') ?? throw new LogicException("The contract requires 'slug'.");
        try {
            TenantSlug::fromString($slug);
        } catch (InvalidValue $refused) {
            // A malformed slug and a reserved one alike, at the member (§5.3 step 2).
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/slug', 'detail' => $refused->getMessage()]],
            ));
        }
        $created = ($this->create)(
            $slug,
            $body->string('name') ?? throw new LogicException("The contract requires 'name'."),
            $body->object('administrator')?->string('email'),
            $clientAddress,
        );

        return $this->responder->created(
            ManagementViews::tenant(new DescribedTenant($created->tenant, $created->hosts)) + [
                'bootstrap_client' => [
                    'client_id' => $created->bootstrapClient->client->id->value,
                    'client_secret' => $created->bootstrapClient->secret,
                ],
                'invitation' => $created->invitation?->value,
            ],
            '/api/v1/tenants/' . $created->tenant->id->value,
        );
    }
}
