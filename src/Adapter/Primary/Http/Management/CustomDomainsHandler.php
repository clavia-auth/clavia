<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Tenancy\CustomDomains\AddCustomDomain;
use Clavia\Application\Tenancy\CustomDomains\CustomDomainRefused;
use Clavia\Application\Tenancy\CustomDomains\ReadCustomDomains;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainName;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `/api/v1/custom-domains`: `GET` lists the tenant's custom domains (`listCustomDomains`), `POST` adds one
 * (`createCustomDomain`). A name the domain refuses, or one under this server's own domain, is `422` at `/domain`.
 */
final readonly class CustomDomainsHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadCustomDomains $read,
        private AddCustomDomain $add,
        private CustomDomainView $view,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        return match ($request->getMethod()) {
            RequestMethodInterface::METHOD_GET => $this->responder->jsonList(array_map(
                fn (CustomDomain $domain): array => $this->view->of($domain),
                $this->read->all(),
            )),
            RequestMethodInterface::METHOD_POST => $this->add(ManagementRequest::of($request)->body),
            default => throw new LogicException('Routed with a method the handler does not serve.'),
        };
    }

    private function add(JsonObject $body): ResponseInterface
    {
        $domain = $body->string('domain') ?? throw new LogicException("The contract requires 'domain'.");
        try {
            $added = ($this->add)(CustomDomainName::fromString($domain));
        } catch (InvalidValue | CustomDomainRefused $refused) {
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/domain', 'detail' => $refused->getMessage()]],
            ));
        }

        return $this->responder->created($this->view->of($added), '/api/v1/custom-domains/' . $added->id->value);
    }
}
