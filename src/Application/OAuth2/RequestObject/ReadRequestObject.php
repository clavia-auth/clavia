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
use Clavia\Application\Port\ClientKeySets;
use Clavia\Application\Port\RequestObjectVerifier;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientJwks;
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
 * client pinned or any accepted one, then its claims are held to {@see RequestObjectClaims}. The keys are
 * the ones the client registered (`jwks`), or the ones it publishes (`jwks_uri`, §5.5) as last read: when
 * an object names a key that set lacks, the set is read again once (a rotation at the client), within the
 * rate {@see ClientKeySets} keeps.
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
        private ClientKeySets $keySets,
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
        $allowed = $client->requestObjectAlgorithm === null
            ? RequestObjectAlgorithm::cases()
            : [$client->requestObjectAlgorithm];

        $claims = $this->verifier->verify($object, $this->keysOf($client), $allowed);
        if ($claims === RequestObjectRefusal::UnknownKey && $client->jwksUri !== null) {
            $fresh = $this->keySets->refreshed($client->jwksUri);
            if ($fresh !== null) {
                $claims = $this->verifier->verify($object, $fresh, $allowed);
            }
        }
        if ($claims instanceof RequestObjectRefusal) {
            throw OAuth2Error::invalidRequestObject($claims->value);
        }
        $refusal = $claims->check($client->id, $this->issuer, $this->clock->now());
        if ($refusal !== null) {
            throw OAuth2Error::invalidRequestObject($refusal->value);
        }

        return RequestParameters::fromPairs($claims->parameters());
    }

    /**
     * @throws OAuth2Error When the client has no keys, or its published ones cannot be read.
     */
    private function keysOf(Client $client): ClientJwks
    {
        if ($client->jwks !== null) {
            return $client->jwks;
        }
        if ($client->jwksUri === null) {
            throw OAuth2Error::invalidRequestObject(RequestObjectRefusal::UnknownKey->value);
        }

        return $this->keySets->current($client->jwksUri)
            ?? throw OAuth2Error::invalidRequestObject(RequestObjectRefusal::KeysUnavailable->value);
    }
}
