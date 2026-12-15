<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Shared;

use Clavia\Application\Tenancy\ResolveTenant;
use Clavia\Application\Tenancy\TenantScope;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response\EmptyResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Runs each request in the scope of the tenant its host names (docs/design/multi-tenancy.md §5.1).
 *
 * The host is the request URI's, which PHP builds from the `Host` header alone (no forwarded host
 * is trusted, `ForwardedHeadersFilterFactory`), lower-cased and without its port (PSR-7). It selects
 * a tenant only by being one of the hosts {@see ResolveTenant} derives; any other host is a bare
 * `404`, before routing, metrics or the audit context, and nothing in the response comes from it.
 *
 * The internal listener (`CLAVIA_LISTENER=internal`, which only Caddy's `:8081` site sets and a client
 * cannot) serves the instance, not a tenant: `/healthz` and `/metrics` are reached by probes under
 * whatever host they use, and run in no tenant's scope.
 */
final readonly class TenantMiddleware implements MiddlewareInterface
{
    public function __construct(
        private ResolveTenant $resolve,
        private TenantScope $scope,
    ) {
    }

    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (($request->getServerParams()[MetricsHandler::LISTENER_PARAMETER] ?? null) === 'internal') {
            return $handler->handle($request);
        }

        $tenant = $this->resolve->byHost($request->getUri()->getHost());
        if ($tenant === null) {
            return new EmptyResponse(StatusCodeInterface::STATUS_NOT_FOUND, ['Cache-Control' => 'no-store']);
        }

        return $this->scope->within($tenant, static fn (): ResponseInterface => $handler->handle($request));
    }
}
