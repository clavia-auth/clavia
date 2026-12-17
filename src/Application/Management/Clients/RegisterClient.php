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
use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\PolicyCannotBeMet;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\PasswordHasher;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\Event\ClientRegistered;
use Clavia\Domain\Client\InitiateLoginUri;
use Clavia\Domain\Client\Ownership;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * `POST /api/v1/clients`: register a client, generating its id and — when confidential —
 * its secret, of which only a hash is kept.
 *
 * A registration no flow could serve is refused here, where it was written, rather
 * than discovered as a broken flow far from it: {@see Client::register()} holds the rules.
 */
final readonly class RegisterClient
{
    public function __construct(
        private ClientRepository $clients,
        private PasswordHasher $hasher,
        private SecretGenerator $secrets,
        private Clock $clock,
        private ClientConnections $connections,
        private BackChannelLogoutRegistration $backChannel,
        private DomainEvents $events,
        private MfaPolicies $policies,
        private KeySetUrlRegistration $keySetUrls,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * A first-party application that names no connections gets every one there is; a
     * third-party one cannot name any.
     *
     * @throws InvalidValue
     * @throws NotFound          When a connection named does not exist.
     * @throws PolicyCannotBeMet When the MFA policy asks for what this server has turned off.
     * @throws SignedRequestObjectsRefused When signed request objects are required of a client without keys.
     * @throws KeySetUrlRefused            When the `jwks_uri` will not be fetched, or comes beside `jwks`.
     */
    public function __invoke(NewClient $new): ClientWithSecret
    {
        if ($new->jwks !== null && $new->jwksUri !== null) {
            throw KeySetUrlRefused::besideHeldKeys();
        }
        $jwksUri = $this->keySetUrls->of($new->jwksUri);
        if ($new->requireSignedRequestObject && $new->jwks === null && $jwksUri === null) {
            throw SignedRequestObjectsRefused::withoutKeys();
        }

        $type = ClientType::tryFrom($new->type) ?? throw new InvalidValue(
            sprintf("Unsupported client type '%s'.", $new->type),
        );
        $authMethod = $new->authMethod === null
            ? ($type === ClientType::Confidential ? ClientAuthMethod::ClientSecretBasic : ClientAuthMethod::None)
            : RegistrationValues::authMethod($new->authMethod);

        // A client proving itself by key (private_key_jwt) holds no secret of this server's to be given once.
        $secret = $authMethod->usesASecret() ? $this->secrets->token() : null;

        $client = Client::register(
            ClientId::generate($this->secrets, $new->firstParty ? Ownership::FirstParty : Ownership::ThirdParty),
            $new->name,
            $type,
            $authMethod,
            $secret === null ? null : $this->hasher->hash($secret),
            RegistrationValues::redirectUris($new->redirectUris),
            RegistrationValues::grantTypes($new->grantTypes),
            RegistrationValues::responseTypes($new->responseTypes),
            $this->clock->now(),
            RegistrationValues::redirectUris($new->postLogoutRedirectUris),
            match (true) {
                $new->connections !== null => $this->connections->existing($new->connections),
                $new->firstParty => $this->connections->every(),
                default => [],
            },
            $this->backChannel->of($new->backChannelLogoutUri, $new->backChannelLogoutSessionRequired),
            $new->requirePkce,
            $this->policies->named($new->mfaPolicy),
            $new->requirePushedAuthorizationRequests,
            $new->requireDpop,
            null,
            $new->accentColor === null ? null : AccentColor::fromString($new->accentColor),
            $new->initiateLoginUri === null ? null : InitiateLoginUri::fromString($new->initiateLoginUri),
            $new->jwks,
            RegistrationValues::requestObjectAlgorithm($new->requestObjectSigningAlg),
            $new->requireSignedRequestObject,
            $jwksUri,
            RegistrationValues::requestObjectEncryption(
                $new->requestObjectEncryptionAlg,
                $new->requestObjectEncryptionEnc,
            ),
            $new->organizationUsage === null ? null : RegistrationValues::organizationUsage($new->organizationUsage),
        );
        $this->transactions->transactional(function () use ($client): void {
            $this->clients->save($client);
            $this->events->dispatch(new ClientRegistered($client));
        });

        return new ClientWithSecret($client, $secret);
    }
}
