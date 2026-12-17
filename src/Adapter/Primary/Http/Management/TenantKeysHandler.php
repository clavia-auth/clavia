<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Tenancy\KeyReferenceRefused;
use Clavia\Application\Tenancy\ReadTenantKeys;
use Clavia\Application\Tenancy\SetTenantKeys;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantKeyReferences;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET|PUT /api/v1/tenants/{tenant_id}/keys` (`getTenantKeys`, `setTenantKeys`), on the system tenant's management host
 * alone: which keys a tenant keeps at the instance's providers, by usage. A usage's references the domain refuses are
 * `422` at the usage; one the provider refuses `422` at its member.
 */
final readonly class TenantKeysHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadTenantKeys $read,
        private SetTenantKeys $set,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);
        $id = TenantId::fromString($management->path('tenant_id'));

        return match ($request->getMethod()) {
            RequestMethodInterface::METHOD_GET => $this->responder->json(self::view(($this->read)($id))),
            RequestMethodInterface::METHOD_PUT => $this->set($id, $management->body),
            default => throw new LogicException('Routed with a method the handler does not serve.'),
        };
    }

    private function set(TenantId $id, JsonObject $body): ResponseInterface
    {
        $requested = [];
        foreach (KeyUsage::cases() as $usage) {
            $references = $body->object($usage->value);
            if ($references === null) {
                continue;
            }
            try {
                $requested[$usage->value] = KeyReferences::of(
                    $usage,
                    $references->string('active') ?? throw new LogicException("The contract requires 'active'."),
                    $references->string('next'),
                    $references->strings('retired') ?? [],
                );
            } catch (InvalidValue $refused) {
                return $this->refused('/' . $usage->value, $refused->getMessage());
            }
        }
        try {
            return $this->responder->json(self::view(($this->set)($id, $requested)));
        } catch (KeyReferenceRefused $refused) {
            return $this->refused($refused->pointer(), $refused->getMessage());
        }
    }

    private function refused(string $pointer, string $detail): ResponseInterface
    {
        return $this->responder->problem(new Problem(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            ContractViolation::REFUSED,
            [['pointer' => $pointer, 'detail' => $detail]],
        ));
    }

    /** @return array<string, array{active: string, next: string|null, retired: list<string>}|null> */
    private static function view(TenantKeyReferences $keys): array
    {
        $view = [];
        foreach (KeyUsage::cases() as $usage) {
            $references = $keys->for($usage);
            $view[$usage->value] = $references === null ? null : [
                'active' => $references->active,
                'next' => $references->next,
                'retired' => $references->retired,
            ];
        }

        return $view;
    }
}
