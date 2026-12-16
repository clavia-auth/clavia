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
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response\EmptyResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /tls/ask?domain=<host>`: Caddy's question before it gets a certificate on demand, at the first TLS
 * handshake naming a host (docs/design/multi-tenancy.md §6.4). `200` for a host some tenant is served at
 * (`ResolveTenant::byHost()`, the request's own rule), `404` for anything else, so no certificate is ever
 * issued for a name nobody serves, and a scanner cycling through names makes no CA work for it.
 *
 * Answered on the internal listener alone, like `/metrics` (the FastCGI parameter `CLAVIA_LISTENER=internal`,
 * which only Caddy's `:8081` site sets): on a public host it is `404`, and Caddy refuses it there too. It
 * says which hosts exist, which is no secret (they resolve), but it is not a public endpoint.
 */
final readonly class TlsAskHandler implements RequestHandlerInterface
{
    /** A DNS name is at most 253 characters (RFC 1035 §2.3.4); anything longer is looked up nowhere. */
    private const int MAX_HOST_LENGTH = 253;

    public function __construct(private ResolveTenant $resolve)
    {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (($request->getServerParams()[MetricsHandler::LISTENER_PARAMETER] ?? null) !== 'internal') {
            return self::answer(StatusCodeInterface::STATUS_NOT_FOUND);
        }
        $query = RequestParameterReader::query($request);
        $domain = $query->get('domain');
        if ($domain === null || $query->isRepeated('domain') || strlen($domain) > self::MAX_HOST_LENGTH) {
            return self::answer(StatusCodeInterface::STATUS_NOT_FOUND);
        }

        return self::answer($this->resolve->byHost($domain) === null
            ? StatusCodeInterface::STATUS_NOT_FOUND
            : StatusCodeInterface::STATUS_OK);
    }

    private static function answer(int $status): ResponseInterface
    {
        return new EmptyResponse($status, ['Cache-Control' => 'no-store']);
    }
}
