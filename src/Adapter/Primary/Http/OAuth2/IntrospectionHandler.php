<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\OAuth2;

use Clavia\Adapter\Primary\Http\Shared\ClientAddress;
use Clavia\Adapter\Primary\Http\Shared\RequestParameterReader;
use Clavia\Application\OAuth2\ClientAuthentication\TooManyFailedRequests;
use Clavia\Application\OAuth2\Token\TokenRequest;
use Clavia\Application\OAuth2\TokenManagement\IntrospectToken;
use Clavia\Application\OAuth2\TokenManagement\TokenIntrospection;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\OAuth2\OAuth2Error;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `POST /oauth2/introspect` — RFC 7662 §2.
 *
 * The answer is a JSON object with `active` and, for an active token, its metadata: the
 * client it was issued to, its scope, the issuer, `iat` and `exp`, the API it is for
 * (`aud`), and its `sub`: for one issued on a person's behalf, the same value the person's ID
 * token carries, with `username` and, for a sign-in this server witnessed, `auth_time` and
 * `acr` (RFC 9470 §6.2); for one issued to a client as itself, the client's id, as its JWT
 * names it (RFC 9068 §2.2), with none of those. A resource server tells the two apart by `sub`
 * alone, as the SDKs do to spare a client a route's step-up (docs/design/sdks.md §2). A token issued for an
 * organisation names it, `org_id` and `org_name`, as its JWT does.
 */
final readonly class IntrospectionHandler implements RequestHandlerInterface
{
    public function __construct(
        private IntrospectToken $introspect,
        private OAuth2Responder $responder,
        private CurrentHosts $tenant,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $authorization = $request->getHeaderLine('Authorization');

        try {
            $introspection = ($this->introspect)(new TokenRequest(
                RequestParameterReader::form($request),
                $authorization === '' ? null : $authorization,
                ClientAddress::of($request),
            ));
        } catch (OAuth2Error $error) {
            return $this->responder->tokenError($error, 'introspection');
        } catch (TooManyFailedRequests $refusal) {
            return $this->responder->tooManyFailures($refusal);
        }

        return $this->responder->success($this->payload($introspection));
    }

    /**
     * @return array<string, mixed>
     */
    private function payload(?TokenIntrospection $introspection): array
    {
        if ($introspection === null) {
            return ['active' => false];
        }

        $payload = [
            'active' => true,
            'client_id' => $introspection->clientId->value,
            'scope' => $introspection->scope->toString(),
            // The issuer of the host it was issued on, whichever host asks: each is an issuer of its own.
            'iss' => $this->tenant->hostsFor($introspection->customDomain)->issuer,
            'iat' => $introspection->issuedAt->getTimestamp(),
            'exp' => $introspection->expiresAt->getTimestamp(),
        ];
        if ($introspection->tokenType !== null) {
            $payload['token_type'] = $introspection->tokenType;
        }
        if ($introspection->audience !== null) {
            $payload['aud'] = $introspection->audience->value;
        }
        // The person, or the client acting as itself: never left out (RFC 7662 §2.2, as AccessTokenClaims).
        $payload['sub'] = $introspection->subject->value ?? $introspection->clientId->value;
        if ($introspection->username !== null) {
            $payload['username'] = $introspection->username;
        }
        if ($introspection->authenticatedAt !== null) {
            $payload['auth_time'] = $introspection->authenticatedAt->getTimestamp();
        }
        if ($introspection->acr !== null) {
            $payload['acr'] = $introspection->acr;
        }
        if ($introspection->dpopJkt !== null) {
            // RFC 9449 §6.2: the resource server checks the proof's key against it.
            $payload['cnf'] = ['jkt' => $introspection->dpopJkt];
        }
        if ($introspection->organization !== null) {
            // The organisation it was issued for, as its JWT names it (docs/design/multi-tenancy-organisations.md §2).
            $payload += $introspection->organization->claims();
        }

        // The API's custom claims (RFC 7662 §2.2 allows any member), after the protocol's, which
        // they never replace: their names are never reserved, and `+` keeps the left side.
        return $payload + $introspection->claims;
    }
}
