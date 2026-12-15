<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Shared\ErrorPage;
use Clavia\Adapter\Primary\Http\Shared\ErrorResponder;
use Clavia\Application\Tenancy\CurrentHosts;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Fronts the `/auth/*` POSTs that carry no CSRF token (sign-out, the colour scheme, the language):
 * only a form of this origin may send one (docs/design/multi-tenancy.md §2, *Tenants share a site*;
 * §7 rule 8).
 *
 * They went without a token because a `SameSite=Lax` cookie never rides a cross-site POST. Tenants
 * share a site (`{root}`): a page of one tenant posting to another's is cross-origin yet same-site, so
 * the other's cookies ride along, and that tenant would sign out or change its look at a stranger's
 * request. The browser says where a form came from: `Sec-Fetch-Site` (Fetch Metadata), which a page
 * cannot set, must be `same-origin`; a browser too old to send it must send an `Origin` (RFC 6454
 * §7, which every browser sends with a POST) equal to the tenant's sign-in origin. Anything else,
 * neither header included, is `403` and changes nothing.
 */
final readonly class SameOriginForm implements MiddlewareInterface
{
    public function __construct(
        private CurrentHosts $tenant,
        private ErrorResponder $errors,
    ) {
    }

    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ($this->isSameOrigin($request)) {
            return $handler->handle($request);
        }

        return $this->errors->respond(
            $request,
            StatusCodeInterface::STATUS_FORBIDDEN,
            ErrorPage::crossOrigin(),
            ['detail' => 'Forbidden'],
            ['Cache-Control' => 'no-store'],
        );
    }

    private function isSameOrigin(ServerRequestInterface $request): bool
    {
        $site = $request->getHeader('Sec-Fetch-Site');
        if ($site !== []) {
            return $site === ['same-origin'];
        }
        $origin = $request->getHeader('Origin');

        return $origin === [$this->tenant->hosts()->webauthnOrigin];
    }
}
