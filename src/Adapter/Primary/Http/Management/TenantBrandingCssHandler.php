<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Branding\CustomCssRefused;
use Clavia\Application\Management\Branding\ReadBranding;
use Clavia\Application\Management\Branding\RemoveCustomCss;
use Clavia\Application\Management\Branding\SetCustomCss;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\CustomCssRefusal;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET | PUT | DELETE /api/v1/branding/css` (`getCustomCss`, `setCustomCss`, `removeCustomCss`): the tenant's own
 * stylesheet. A refusal is a `422` listing each one at `/css` with its line, naming what was refused and never the
 * text around it.
 */
final readonly class TenantBrandingCssHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadBranding $read,
        private SetCustomCss $set,
        private RemoveCustomCss $remove,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_GET:
                return $this->responder->json(self::view($this->read->css()));
            case RequestMethodInterface::METHOD_PUT:
                try {
                    $kept = ($this->set)((string) ManagementRequest::of($request)->body->string('css'));
                } catch (CustomCssRefused $refused) {
                    return $this->responder->problem(new Problem(
                        StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                        ContractViolation::REFUSED,
                        array_map(
                            static fn (CustomCssRefusal $refusal): array => [
                                'pointer' => '/css',
                                'line' => $refusal->line,
                                'detail' => $refusal->reason,
                            ],
                            $refused->refusals,
                        ),
                    ));
                }

                return $this->responder->json(self::view($kept));
            case RequestMethodInterface::METHOD_DELETE:
                ($this->remove)();

                return $this->responder->noContent();
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }

    /** @return array{css: string, version: string} */
    private static function view(CustomCss $css): array
    {
        return ['css' => $css->text, 'version' => $css->version];
    }
}
