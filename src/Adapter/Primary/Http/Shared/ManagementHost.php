<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Shared;

use Clavia\Domain\Tenancy\TenantHosts;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response\EmptyResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The machine planes (`/api/v1`, `/scim/v2`, `/access/v1`) answer on the tenant's management host
 * alone (docs/design/multi-tenancy.md §5.1 step 4). Caddy routes them there and nowhere else; this is
 * the same rule held by PHP, so the Caddyfile is not the only wall between the sign-in origin and the
 * administrative one.
 */
final class ManagementHost
{
    private function __construct()
    {
    }

    /**
     * A bare `404`, as Caddy answers, when the request did not come to the tenant's management host
     * (an `auth.*` host, the system issuer's own); null when it did.
     */
    public static function refusal(ServerRequestInterface $request, TenantHosts $hosts): ?ResponseInterface
    {
        // RFC 3986 §3.2.2: a host compares without regard to case.
        return strtolower($request->getUri()->getHost()) === $hosts->managementHost
            ? null
            : new EmptyResponse(StatusCodeInterface::STATUS_NOT_FOUND, ['Cache-Control' => 'no-store']);
    }
}
