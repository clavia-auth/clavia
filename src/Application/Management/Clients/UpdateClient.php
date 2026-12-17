<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Clients;

use Clavia\Application\Management\MfaPolicies;
use Clavia\Application\Management\Conflict;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\PolicyCannotBeMet;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\Event\ClientChanged;
use Clavia\Domain\Client\InitiateLoginUri;
use Clavia\Domain\Client\JwksUri;
use Clavia\Domain\Shared\InvalidValue;

/**
 * `PATCH /api/v1/clients/{client_id}`: the merged registration is checked as a new one
 * would be, so removing the last redirect URI of a code-flow client is refused.
 */
final readonly class UpdateClient
{
    public function __construct(
        private ClientRepository $clients,
        private BackChannelLogoutRegistration $backChannel,
        private DomainEvents $events,
        private MfaPolicies $policies,
        private KeySetUrlRegistration $keySetUrls,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws NotFound
     * @throws InvalidValue
     * @throws PolicyCannotBeMet When the MFA policy asks for what this server has turned off.
     * @throws SignedRequestObjectsRefused When a client that must sign its requests would have no keys.
     * @throws KeySetUrlRefused            When the `jwks_uri` will not be fetched, or comes beside `jwks`.
     */
    public function __invoke(ClientId $id, ClientChanges $changes): Client
    {
        // Worked out from the client as first read, a new back-channel URI or jwks_uri checked over the network
        // without any row locked (#468); then saved only if the client, its row locked, is still that one (#464):
        // a change saved meanwhile (an operator's, or the client's own through RFC 7592) is a conflict, never
        // written over.
        $read = $this->clients->find($id) ?? throw NotFound::of('client');
        $updated = $this->changed($read, $changes);

        return $this->transactions->transactional(function () use ($id, $read, $updated, $changes): Client {
            $current = $this->clients->lockForChange($id) ?? throw NotFound::of('client');
            if ($current != $read) {
                throw new Conflict('The client changed while this change was made: read it again and send it again.');
            }
            $this->clients->save($updated);
            $this->events->dispatch(new ClientChanged($updated->id, self::fields($changes)));

            return $updated;
        });
    }

    /** The client with the changes asked for. */
    private function changed(Client $client, ClientChanges $changes): Client
    {
        $updated = $client->reconfigure(
            $changes->name ?? $client->name,
            $changes->redirectUris === null
                ? $client->redirectUris
                : RegistrationValues::redirectUris($changes->redirectUris),
            $changes->grantTypes === null
                ? $client->grantTypes
                : RegistrationValues::grantTypes($changes->grantTypes),
            $changes->responseTypes === null
                ? $client->responseTypes
                : RegistrationValues::responseTypes($changes->responseTypes),
            $changes->authMethod === null
                ? $client->authMethod
                : RegistrationValues::authMethod($changes->authMethod),
            $changes->postLogoutRedirectUris === null
                ? null
                : RegistrationValues::redirectUris($changes->postLogoutRedirectUris),
        );
        if ($changes->changesBackChannelLogoutUri || $changes->backChannelLogoutSessionRequired !== null) {
            $updated = $updated->withBackChannelLogout($this->backChannel->of(
                $changes->changesBackChannelLogoutUri
                    ? $changes->backChannelLogoutUri
                    : $client->backChannelLogout?->uri->value,
                $changes->backChannelLogoutSessionRequired ?? $client->backChannelLogout->sessionRequired ?? false,
            ));
        }
        if ($changes->requirePkce !== null) {
            $updated = $updated->withPkceRequired($changes->requirePkce);
        }
        if ($changes->mfaPolicy !== null) {
            $updated = $updated->requiringMfa($this->policies->named($changes->mfaPolicy));
        }
        if ($changes->requirePushedAuthorizationRequests !== null) {
            $updated = $updated->withPushedAuthorizationRequestsRequired($changes->requirePushedAuthorizationRequests);
        }
        if ($changes->requireDpop !== null) {
            $updated = $updated->withDpopRequired($changes->requireDpop);
        }
        if ($changes->claims !== null) {
            $updated = $updated->withClaims($changes->claims);
        }
        if ($changes->organizationUsage !== null) {
            $updated = $updated->withOrganizationUsage(
                RegistrationValues::organizationUsage($changes->organizationUsage),
            );
        }
        if ($changes->changesAccentColor) {
            $updated = $updated->withAccentColor(
                $changes->accentColor === null ? null : AccentColor::fromString($changes->accentColor),
            );
        }
        if ($changes->changesInitiateLoginUri) {
            $updated = $updated->withInitiateLoginUri(
                $changes->initiateLoginUri === null ? null : InitiateLoginUri::fromString($changes->initiateLoginUri),
            );
        }
        if (
            $changes->changesJwks
            || $changes->changesJwksUri
            || $changes->changesRequestObjectSigningAlg
            || $changes->requireSignedRequestObject !== null
        ) {
            [$jwks, $jwksUri] = $this->keys($client, $changes);
            $required = $changes->requireSignedRequestObject ?? $client->requiresSignedRequestObject;
            if ($required && $jwks === null && $jwksUri === null) {
                throw SignedRequestObjectsRefused::withoutKeys();
            }
            $updated = $updated->withRequestObjects(
                $jwks,
                $changes->changesRequestObjectSigningAlg
                    ? RegistrationValues::requestObjectAlgorithm($changes->requestObjectSigningAlg)
                    : $client->requestObjectAlgorithm,
                $required,
                $jwksUri,
            );
        }
        if ($changes->changesRequestObjectEncryptionAlg || $changes->changesRequestObjectEncryptionEnc) {
            $pinned = $client->requestObjectEncryption;
            $updated = $updated->withRequestObjectEncryption(RegistrationValues::requestObjectEncryption(
                $changes->changesRequestObjectEncryptionAlg
                    ? $changes->requestObjectEncryptionAlg
                    : $pinned?->algorithm->value,
                $changes->changesRequestObjectEncryptionEnc
                    ? $changes->requestObjectEncryptionEnc
                    : $pinned?->encryption?->value,
            ));
        }
        return $updated;
    }

    /**
     * What the request set, by API field name — the trail says what changed, not to what.
     *
     * @return list<string>
     */
    private static function fields(ClientChanges $changes): array
    {
        return array_keys(array_filter([
            'name' => $changes->name !== null,
            'token_endpoint_auth_method' => $changes->authMethod !== null,
            'redirect_uris' => $changes->redirectUris !== null,
            'grant_types' => $changes->grantTypes !== null,
            'response_types' => $changes->responseTypes !== null,
            'post_logout_redirect_uris' => $changes->postLogoutRedirectUris !== null,
            'backchannel_logout_uri' => $changes->changesBackChannelLogoutUri,
            'backchannel_logout_session_required' => $changes->backChannelLogoutSessionRequired !== null,
            'require_pkce' => $changes->requirePkce !== null,
            'mfa_policy' => $changes->mfaPolicy !== null,
            'require_pushed_authorization_requests' => $changes->requirePushedAuthorizationRequests !== null,
            'dpop_bound_access_tokens' => $changes->requireDpop !== null,
            'claims' => $changes->claims !== null,
            'accent_color' => $changes->changesAccentColor,
            'initiate_login_uri' => $changes->changesInitiateLoginUri,
            'jwks' => $changes->changesJwks,
            'request_object_signing_alg' => $changes->changesRequestObjectSigningAlg,
            'require_signed_request_object' => $changes->requireSignedRequestObject !== null,
            'jwks_uri' => $changes->changesJwksUri,
            'request_object_encryption_alg' => $changes->changesRequestObjectEncryptionAlg,
            'request_object_encryption_enc' => $changes->changesRequestObjectEncryptionEnc,
            'organization_usage' => $changes->organizationUsage !== null,
        ]));
    }

    /**
     * The client's keys after the changes (RFC 7591 §2: held or published, never both): a set given removes
     * the URL, a URL given removes the set, and `null` for either removes just that one.
     *
     * @return array{ClientJwks|null, JwksUri|null}
     *
     * @throws KeySetUrlRefused
     */
    private function keys(Client $client, ClientChanges $changes): array
    {
        if ($changes->jwks !== null && $changes->jwksUri !== null) {
            throw KeySetUrlRefused::besideHeldKeys();
        }
        $jwks = $changes->changesJwks ? $changes->jwks : $client->jwks;
        $jwksUri = $changes->changesJwksUri ? $this->keySetUrls->of($changes->jwksUri) : $client->jwksUri;
        if ($changes->jwks !== null) {
            $jwksUri = null;
        }
        if ($changes->changesJwksUri && $jwksUri !== null) {
            $jwks = null;
        }

        return [$jwks, $jwksUri];
    }
}
