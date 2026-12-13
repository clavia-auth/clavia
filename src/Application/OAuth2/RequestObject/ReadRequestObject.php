<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\RequestObject;

use Clavia\Application\OAuth2\RequestParameters;
use Clavia\Application\Port\RequestObjectVerifier;
use Clavia\Domain\Client\Client;
use Clavia\Domain\OAuth2\OAuth2Error;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
use Clavia\Domain\Shared\Clock;

/**
 * The one door a signed authorization request goes through (RFC 9101; docs/design/signed-authorization-requests.md
 * §5.2), wherever it arrives: in a push to `/oauth2/par` (RFC 9126 §3).
 *
 * The object is verified with the keys of the client the request is sent under, by the algorithm the
 * client pinned or any accepted one, then its claims are held to {@see RequestObjectClaims}.
 * What comes back is the object's parameters, and only those (RFC 9101 §6.3): every other parameter of
 * the request, but the client's credentials already checked, is ignored.
 *
 * Every refusal of the object itself is one `invalid_request_object` with one description; the reason
 * travels on the error for the log, never to the client.
 */
final readonly class ReadRequestObject
{
    /** The largest object read: far beyond any request, small enough to bound the work a forgery causes. */
    public const int MAX_BYTES = 32768;

    public function __construct(
        private RequestObjectVerifier $verifier,
        private Clock $clock,
        private string $issuer,
    ) {
    }

    /**
     * @throws OAuth2Error `invalid_request` for a request object sent twice or beside a `request_uri`;
     *                     `invalid_request_object` for an object that does not stand.
     */
    public function __invoke(RequestParameters $request, Client $client): RequestParameters
    {
        $object = $request->get('request');
        if ($object === null || $request->isRepeated('request') || $request->get('request_uri') !== null) {
            throw OAuth2Error::invalidRequest("Send one 'request' object, and no 'request_uri' beside it.");
        }
        if (strlen($object) > self::MAX_BYTES) {
            throw OAuth2Error::invalidRequestObject(RequestObjectRefusal::Malformed->value);
        }
        if ($client->jwks === null) {
            throw OAuth2Error::invalidRequestObject(RequestObjectRefusal::UnknownKey->value);
        }

        $claims = $this->verifier->verify(
            $object,
            $client->jwks,
            $client->requestObjectAlgorithm === null
                ? RequestObjectAlgorithm::cases()
                : [$client->requestObjectAlgorithm],
        );
        if ($claims instanceof RequestObjectRefusal) {
            throw OAuth2Error::invalidRequestObject($claims->value);
        }
        $refusal = $claims->check($client->id, $this->issuer, $this->clock->now());
        if ($refusal !== null) {
            throw OAuth2Error::invalidRequestObject($refusal->value);
        }

        return RequestParameters::fromPairs($claims->parameters());
    }
}
