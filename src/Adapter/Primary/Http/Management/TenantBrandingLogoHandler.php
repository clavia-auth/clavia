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
use Clavia\Application\Management\Branding\RemoveBrandingLogo;
use Clavia\Application\Management\Branding\SetBrandingLogo;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET | PUT | DELETE /api/v1/branding/logo` (`getBrandingLogo`, `setBrandingLogo`, `removeBrandingLogo`): the
 * tenant's logo on its sign-in pages. The body of a `PUT` is the image itself, whose content decides what it is.
 */
final readonly class TenantBrandingLogoHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadBranding $read,
        private SetBrandingLogo $set,
        private RemoveBrandingLogo $remove,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        switch ($request->getMethod()) {
            case RequestMethodInterface::METHOD_GET:
                $logo = $this->read->logo();

                return $this->responder->image($logo->mediaType, $logo->content);
            case RequestMethodInterface::METHOD_PUT:
                ($this->set)((string) $request->getBody());

                return $this->responder->noContent();
            case RequestMethodInterface::METHOD_DELETE:
                ($this->remove)();

                return $this->responder->noContent();
            default:
                throw new LogicException('Routed with a method the handler does not serve.');
        }
    }
}
