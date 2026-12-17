<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Tenancy\CustomDomains\CustomDomainNotProven;
use Clavia\Application\Tenancy\CustomDomains\DeleteCustomDomain;
use Clavia\Application\Tenancy\CustomDomains\ReadCustomDomains;
use Clavia\Application\Tenancy\CustomDomains\VerifyCustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `/api/v1/custom-domains/{custom_domain_id}` (`getCustomDomain`, `deleteCustomDomain`) and `…/verify`
 * (`verifyCustomDomain`): a record not found when asked is `409`, nothing changed.
 */
final readonly class CustomDomainHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadCustomDomains $read,
        private VerifyCustomDomain $verify,
        private DeleteCustomDomain $delete,
        private CustomDomainView $view,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $id = CustomDomainId::fromString(ManagementRequest::of($request)->path('custom_domain_id'));
        $verifying = str_ends_with($request->getUri()->getPath(), '/verify');

        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_GET:
                return $this->responder->json($this->view->of($this->read->one($id)));
            case RequestMethodInterface::METHOD_POST:
                if (! $verifying) {
                    throw new LogicException('Routed with a method the handler does not serve.');
                }
                try {
                    return $this->responder->json($this->view->of(($this->verify)($id)));
                } catch (CustomDomainNotProven $refused) {
                    return $this->responder->problem(
                        new Problem(StatusCodeInterface::STATUS_CONFLICT, $refused->getMessage()),
                    );
                }
            case RequestMethodInterface::METHOD_DELETE:
                ($this->delete)($id);

                return $this->responder->noContent();
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
