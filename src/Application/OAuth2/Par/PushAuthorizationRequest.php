<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Par;

use Clavia\Application\OAuth2\Authorize\AuthorizationRequestRules;
use Clavia\Application\OAuth2\ClientAuthentication\ClientAuthenticator;
use Clavia\Application\OAuth2\ClientAuthentication\TooManyFailedRequests;
use Clavia\Application\OAuth2\Dpop\ReadDpopProof;
use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\OAuth2\Token\TokenRequest;
use Clavia\Application\Oidc\Discovery\ProviderMetadata;
use Clavia\Application\Port\PushedAuthorizationRequestStore;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\OAuth2\Dpop\DpopRefusal;
use Clavia\Domain\OAuth2\Dpop\ProofRequirement;
use Clavia\Domain\OAuth2\MaxAge;
use Clavia\Domain\OAuth2\OAuth2Error;
use Clavia\Domain\OAuth2\Prompt;
use Clavia\Domain\OAuth2\PushedAuthorizationRequest;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * `POST /oauth2/par` (RFC 9126 §2): a client pushes its authorization request over the back
 * channel, and gets a `request_uri` for the browser to carry to the authorization endpoint.
 *
 * The client authenticates as it would at the token endpoint (§2), so a confidential client's
 * request is known to be its own, and a public client names itself with `client_id`. The request
 * is then held to every rule of the authorization endpoint ({@see AuthorizationRequestRules}),
 * and refused here — as a JSON error, §2.3 — rather than later in a browser. `request_uri` is
 * refused outright: only this endpoint hands it out (§2.1).
 *
 * The request may come as a signed request object, `request` (§3, RFC 9101;
 * docs/design/signed-authorization-requests.md §5.3): {@see ReadRequestObject} verifies it with the
 * client's keys, and its parameters alone are the request. A client registered with
 * `require_signed_request_object` sends nothing else (RFC 9101 §10.5): anything unsigned is
 * `invalid_request` (§2.3). The held request remembers it was signed.
 *
 * What is held is the request without the client's credentials: `client_secret` never reaches
 * storage.
 *
 * A push carrying a DPoP proof (RFC 9449 §10.1; the server's nonce required, as at the token
 * endpoint) binds the request to the proof's key: its `dpop_jkt` becomes the proof's thumbprint,
 * and a `dpop_jkt` naming another key is refused.
 */
final readonly class PushAuthorizationRequest
{
    /** Every method the token endpoint takes: a public client pushes too (§2). */
    public const array AUTH_METHODS = [
        ClientAuthMethod::ClientSecretBasic,
        ClientAuthMethod::ClientSecretPost,
        ClientAuthMethod::PrivateKeyJwt,
        ClientAuthMethod::None,
    ];

    /**
     * @param positive-int     $lifetimeSeconds How long a `request_uri` is good for (`CLAVIA_PAR_LIFETIME`).
     * @param CurrentHosts     $tenant          Whose endpoint this is: its URL, as discovery names it, is a DPoP
     *                                          proof's `htu`.
     */
    public function __construct(
        private ClientAuthenticator $authenticator,
        private AuthorizationRequestRules $rules,
        private PushedAuthorizationRequestStore $pushedRequests,
        private SecretGenerator $secrets,
        private int $lifetimeSeconds,
        private ReadDpopProof $dpop,
        private CurrentHosts $tenant,
        private ReadRequestObject $requestObjects,
    ) {
    }

    /**
     * @throws OAuth2Error           `invalid_client`, or what the authorization endpoint would answer.
     * @throws TooManyFailedRequests
     */
    public function __invoke(TokenRequest $request): PushedRequestAccepted
    {
        // RFC 9126 §2: a client assertion may name this endpoint as its audience.
        $client = $this->authenticator->authenticate(
            $request->credentials(),
            self::AUTH_METHODS,
            [ProviderMetadata::PUSHED_AUTHORIZATION_REQUEST_ENDPOINT],
        );
        $parameters = $request->parameters;

        if ($parameters->get('request_uri') !== null) {
            throw OAuth2Error::invalidRequest("A pushed request carries no 'request_uri': this endpoint hands it out.");
        }
        $clientId = $parameters->get('client_id');
        if ($clientId !== null && $clientId !== $client->id->value) {
            throw OAuth2Error::invalidRequest("The 'client_id' is not the client that authenticated.");
        }
        $parameters = $parameters->without('client_secret')->with('client_id', $client->id->value);

        // RFC 9126 §3: a request object stands for the whole request, and only its parameters count
        // (RFC 9101 §6.3). A client required to sign sends nothing else (RFC 9126 §2.3).
        $signed = $parameters->get('request') !== null;
        if ($signed) {
            $parameters = ($this->requestObjects)($parameters, $client, $request->clientAddress);
        } elseif ($client->requiresSignedRequestObject) {
            throw OAuth2Error::invalidRequest(
                'This client must send its authorization requests as a signed request object.',
            );
        }

        $endpoint = $this->tenant->hosts()->issuer . ProviderMetadata::PUSHED_AUTHORIZATION_REQUEST_ENDPOINT;
        $proof = ($this->dpop)($request->dpopProofs, new ProofRequirement('POST', $endpoint), true);
        $requestedKey = AuthorizationRequestRules::dpopKey($parameters);
        if ($proof !== null) {
            if ($requestedKey !== null && ! $requestedKey->equals($proof->thumbprint)) {
                throw OAuth2Error::invalidDpopProof(DpopRefusal::WrongKey->value);
            }
            $parameters = $parameters->with('dpop_jkt', $proof->thumbprint->value);
        }

        AuthorizationRequestRules::refuseRequestUri($parameters);
        $this->rules->redirectUri($parameters, $client);
        [$scope] = $this->rules->validate($parameters, $client);
        $nonce = $this->rules->nonce($parameters, $client, $scope);
        AuthorizationRequestRules::challenge($parameters, $client, $nonce);
        Prompt::fromParameter($parameters->get('prompt'));
        MaxAge::fromParameter($parameters->get('max_age'));
        AuthorizationRequestRules::requirement($parameters);

        $handle = $this->secrets->token();
        $this->pushedRequests->push(
            $handle,
            new PushedAuthorizationRequest(
                $client->id,
                $parameters->pairs(),
                $signed,
                $this->tenant->hosts()->customDomain,
            ),
            $this->lifetimeSeconds,
        );

        return new PushedRequestAccepted(
            PushedAuthorizationRequest::uriFor($handle),
            $this->lifetimeSeconds,
            $proof === null ? null : $this->dpop->currentNonce(),
        );
    }
}
