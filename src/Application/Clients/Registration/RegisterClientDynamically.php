<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Clients\Registration;

use Clavia\Application\Audit\AuditContext;
use Clavia\Application\Port\AddressCounter;
use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\AttemptSubject;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\PasswordHasher;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Audit\Actor;
use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\Event\ClientRegistered;
use Clavia\Domain\Client\Ownership;
use Clavia\Domain\Client\Registration\ClientRegistration;
use Clavia\Domain\Client\Registration\ClientRegistrationRepository;
use Clavia\Domain\Client\Registration\InitialAccessTokenId;
use Clavia\Domain\Client\Registration\InitialAccessTokenRepository;
use Clavia\Domain\Client\Registration\RegistrationAccess;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * `POST /oauth2/register` (RFC 7591 §3; docs/design/dynamic-client-registration.md §5.1,
 * docs/design/open-client-registration.md §5.1): software registers itself as a client.
 *
 * The client is **third-party by construction**: its id is generated with
 * {@see Ownership::ThirdParty}, from nothing in the request, so it is refused every system API
 * before anyone signs in and at the token endpoint, asked for consent on every scope, and given no
 * connections of its own. PKCE stays required, and the operator's levers (MFA policy, pushed
 * requests) keep their defaults.
 *
 * In order: the client address is counted (registrations, valid or not; an IPv6 address by its /64).
 * Then the request decides the path:
 *
 * - **it carries credentials**: the protected path, whatever the mode. The token is looked up,
 *   spending nothing; the metadata is read; then one transaction spends a use (a race for the last
 *   one is lost here), registers the client and its registration, and dispatches `ClientRegistered`
 *   with the token named. Anything but a usable initial access token is refused: under `open`, a bad
 *   token is never quietly an open registration;
 * - **it carries none, and registration is open**: the address's open registrations within the
 *   window are bounded; the metadata is read under the open policy; the unvetted clients never used
 *   are bounded (`RegistrationFull`); then one transaction registers the client unvetted and
 *   dispatches `ClientRegistered` with no token, and the address's open count grows;
 * - **it carries none otherwise**: refused, a bare challenge.
 *
 * Either way the new client is the actor.
 *
 * The bounds are checked, then counted, as the send limits are: a burst of concurrent requests can
 * overshoot one by the size of the burst, which the count of every request per address bounds in turn.
 * They are about volume over a window, where that does not matter.
 */
final readonly class RegisterClientDynamically
{
    /**
     * @param positive-int $limit         Registrations one client address may ask for per window.
     * @param positive-int $windowSeconds
     */
    public function __construct(
        private InitialAccessTokenRepository $initialAccessTokens,
        private ClientRepository $clients,
        private ClientRegistrationRepository $registrations,
        private RegistrationMetadata $metadata,
        private PasswordHasher $hasher,
        private SecretGenerator $secrets,
        private Clock $clock,
        private TransactionManager $transactions,
        private AttemptCounter $counter,
        private AuditContext $audit,
        private DomainEvents $events,
        private int $limit,
        private int $windowSeconds,
        private OpenRegistration $open,
    ) {
    }

    /**
     * @param string|null             $initialAccessToken  The bearer token the request carried.
     * @param array<array-key, mixed> $members             The request's JSON object.
     * @param bool                    $carriesCredentials Whether the request named credentials at all: a
     *                                                    token in another scheme is refused, never ignored.
     *
     * @throws TooManyRegistrations
     * @throws InitialAccessTokenRejected
     * @throws RegistrationRefused
     * @throws RegistrationFull
     */
    public function __invoke(
        #[\SensitiveParameter] ?string $initialAccessToken,
        array $members,
        string $clientAddress,
        ?bool $carriesCredentials = null,
    ): ClientRegisteredItself {
        $address = RegistrationAddress::of($clientAddress);
        $subject = AttemptSubject::perAddress(AddressCounter::ClientRegistration, $address);
        if ($this->counter->count($subject) >= $this->limit) {
            throw new TooManyRegistrations($this->windowSeconds);
        }
        $this->counter->increment($subject, $this->windowSeconds);

        if (($carriesCredentials ?? $initialAccessToken !== null) || ! $this->open->open) {
            return $this->protected($initialAccessToken, $members);
        }

        return $this->openly($members, $address);
    }

    /**
     * @param array<array-key, mixed> $members
     *
     * @throws InitialAccessTokenRejected
     * @throws RegistrationRefused
     */
    private function protected(
        #[\SensitiveParameter] ?string $initialAccessToken,
        array $members,
    ): ClientRegisteredItself {
        $now = $this->clock->now();
        $digest = $initialAccessToken === null ? null : Digest::of($initialAccessToken);
        if ($digest === null || $this->initialAccessTokens->findByDigest($digest)?->isUsableAt($now) !== true) {
            throw new InitialAccessTokenRejected();
        }

        $metadata = $this->metadata->read($members, RegistrationAccess::Protected);

        return $this->transactions->transactional(function () use ($digest, $metadata): ClientRegisteredItself {
            $spentFrom = $this->initialAccessTokens->spendOne($digest, $this->clock->now())
                ?? throw new InitialAccessTokenRejected();

            return $this->register($metadata, RegistrationAccess::Protected, $spentFrom);
        });
    }

    /**
     * @param array<array-key, mixed> $members
     *
     * @throws TooManyRegistrations
     * @throws RegistrationRefused
     * @throws RegistrationFull
     */
    private function openly(array $members, string $address): ClientRegisteredItself
    {
        // Successes only: a developer fixing a refused request is not counted against.
        $subject = AttemptSubject::perAddress(AddressCounter::OpenClientRegistration, $address);
        if ($this->counter->count($subject) >= $this->open->perAddress) {
            throw new TooManyRegistrations($this->open->windowSeconds);
        }
        $metadata = $this->metadata->read($members, RegistrationAccess::Open);
        if ($this->registrations->countOpenNeverUsed() >= $this->open->maxUnused) {
            throw new RegistrationFull();
        }

        $registered = $this->transactions->transactional(
            fn (): ClientRegisteredItself => $this->register($metadata, RegistrationAccess::Open, null),
        );
        $this->counter->increment($subject, $this->open->windowSeconds);

        return $registered;
    }

    /**
     * In the caller's transaction: the client, its registration, the event.
     *
     * @throws RegistrationRefused
     */
    private function register(
        ClientMetadata $metadata,
        RegistrationAccess $access,
        ?InitialAccessTokenId $spentFrom,
    ): ClientRegisteredItself {
        $now = $this->clock->now();
        // A client proving itself by key (private_key_jwt) is given no secret (RFC 7591 §3.2.1: it is optional).
        $clientSecret = $metadata->authMethod->usesASecret() ? $this->secrets->token() : null;
        try {
            $client = Client::register(
                ClientId::generate($this->secrets, Ownership::ThirdParty),
                $metadata->name,
                $metadata->type,
                $metadata->authMethod,
                $clientSecret === null ? null : $this->hasher->hash($clientSecret),
                $metadata->redirectUris,
                $metadata->grantTypes,
                $metadata->responseTypes,
                $now,
                $metadata->postLogoutRedirectUris,
                [],
                $metadata->backChannelLogout,
                true,
                MfaPolicy::Optional,
                false,
                $metadata->requireDpop,
                jwks: $metadata->jwks,
                requestObjectAlgorithm: $metadata->requestObjectAlgorithm,
                requiresSignedRequestObject: $metadata->requireSignedRequestObject,
                jwksUri: $metadata->jwksUri,
                requestObjectEncryption: $metadata->requestObjectEncryption,
            );
        } catch (InvalidValue $contradiction) {
            // The domain's rules, as for an operator's client: they state a rule, never a value.
            throw RegistrationRefused::metadata($contradiction->getMessage());
        }

        $accessToken = $this->secrets->token();
        $registration = new ClientRegistration(
            $client->id,
            Digest::of($accessToken),
            $spentFrom,
            $now,
            access: $access,
        );
        $this->clients->save($client);
        $this->registrations->add($registration);
        $this->audit->actAs(Actor::application($client->id));
        $this->events->dispatch(new ClientRegistered($client, $spentFrom, $access));

        return new ClientRegisteredItself($client, $registration, $clientSecret, $accessToken);
    }
}
