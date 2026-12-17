<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Claims\ClaimMappings;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectEncryption;
use Clavia\Domain\Organization\OrganizationUsage;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\Url;
use DateTimeImmutable;

/**
 * A client application registered with this authorization server (RFC 6749 §2).
 *
 * A client holds no scope of its own. A scope means nothing without an API, so what
 * may be requested is decided by the API named in `audience` and by what the user (or,
 * for a machine, its client grant) holds there. A per-client scope list would be a
 * third answer to the same question, one that names no API and can only drift from the
 * two that do.
 *
 * Who runs it ({@see Ownership}) is read from its id: a third-party application is
 * registered under a `tpc_` id, and that never changes.
 *
 * A first-party application lists the connections its users may sign in through. A
 * third-party one lists none: it gets the domain connections, and those only.
 *
 * Every client proves its codes with PKCE unless relieved of it ({@see $requiresPkce}),
 * and only a confidential one can be: OAuth 2.1 §7.5.1 allows a client that holds a
 * secret to rely on the OpenID Connect `nonce` instead.
 */
final readonly class Client
{
    /**
     * The loopback authorities a public client's redirect URI may be registered on without a port
     * (RFC 8252 §7.3): the IP literals only. Never `localhost` by name, which a resolver may send
     * elsewhere (§8.3).
     */
    private const array LOOPBACK_AUTHORITIES = ['http://127.0.0.1', 'http://[::1]'];

    private const int MAX_NAME_LENGTH = 120;

    /**
     * @param non-empty-string|null $secretHash
     * @param list<Url>             $redirectUris
     * @param list<GrantType>       $grantTypes
     * @param list<ResponseType>    $responseTypes
     * @param list<Url>             $postLogoutRedirectUris
     * @param list<ConnectionName>  $connections            Unique, sorted by name.
     */
    private function __construct(
        public ClientId $id,
        public string $name,
        public ClientType $type,
        public ClientAuthMethod $authMethod,
        private ?string $secretHash,
        public array $redirectUris,
        public array $grantTypes,
        public array $responseTypes,
        public DateTimeImmutable $createdAt,
        public array $postLogoutRedirectUris,
        public array $connections,
        public ?BackChannelLogout $backChannelLogout,
        public bool $requiresPkce,
        public MfaPolicy $mfaPolicy,
        public bool $requiresPushedAuthorizationRequests,
        public bool $requiresDpop,
        public ClaimMappings $claims,
        public ?AccentColor $accentColor,
        public ?InitiateLoginUri $initiateLoginUri,
        public ?ClientJwks $jwks,
        public ?RequestObjectAlgorithm $requestObjectAlgorithm,
        public bool $requiresSignedRequestObject,
        public ?JwksUri $jwksUri,
        public ?RequestObjectEncryption $requestObjectEncryption,
        public OrganizationUsage $organizationUsage = OrganizationUsage::Deny,
    ) {
    }

    /**
     * Register a client. The same rules apply when one is read back from storage, so a
     * client that exists is always coherent.
     *
     * @param string|null        $secretHash    A hash from the password hasher, never the secret itself.
     * @param list<Url>          $redirectUris  Where authorization responses may be sent, matched exactly.
     * @param list<GrantType>    $grantTypes    What it may ask of the token endpoint.
     * @param list<ResponseType> $responseTypes What it may ask of the authorization endpoint.
     * @param list<Url>          $postLogoutRedirectUris Where a sign-out it starts may send the browser back
     *                                                  (RP-Initiated Logout 1.0 §3.1), matched exactly.
     * @param list<ConnectionName> $connections         The connections its users may sign in through.
     * @param BackChannelLogout|null $backChannelLogout Where to tell it that a session ended; null when
     *                                                  it does not want to be told.
     * @param bool               $requiresPkce  False lets an OpenID Connect request carrying a `nonce`
     *                                          go without PKCE; only for a confidential client.
     * @param MfaPolicy          $mfaPolicy     Whether its users must sign in with more than one factor.
     * @param bool               $requiresPushedAuthorizationRequests Whether its authorization requests must
     *                                          be pushed first (RFC 9126 §6), and arrive by reference.
     * @param bool               $requiresDpop  Whether every token it is issued must be bound to a DPoP
     *                                          key (`dpop_bound_access_tokens`, RFC 9449 §5.2).
     * @param AccentColor|null   $accentColor   Its colour on the sign-in pages; null for this server's.
     * @param InitiateLoginUri|null $initiateLoginUri Where it starts a sign-in of its own; null when it
     *                                          registered none.
     * @param ClientJwks|null    $jwks          The public keys that verify what it signs (RFC 7591 §2);
     *                                          null when it registered none.
     * @param RequestObjectAlgorithm|null $requestObjectAlgorithm The one algorithm its request objects
     *                                          are signed with (`request_object_signing_alg`); null for
     *                                          any accepted one its keys suit.
     * @param bool               $requiresSignedRequestObject Whether its authorization requests must come
     *                                          as signed request objects (RFC 9101 §10.5).
     * @param JwksUri|null       $jwksUri       Where it publishes those keys instead (RFC 7591 §2); null when
     *                                          it publishes none. Never with `$jwks`.
     * @param RequestObjectEncryption|null $requestObjectEncryption What it encrypts its request objects with
     *                                          (`request_object_encryption_alg`, `_enc`); null for any accepted.
     *
     * @throws InvalidValue When the registration contradicts itself, or a third-party client would
     *                      list connections.
     */
    public static function register(
        ClientId $id,
        string $name,
        ClientType $type,
        ClientAuthMethod $authMethod,
        #[\SensitiveParameter] ?string $secretHash,
        array $redirectUris,
        array $grantTypes,
        array $responseTypes,
        DateTimeImmutable $createdAt,
        array $postLogoutRedirectUris = [],
        array $connections = [],
        ?BackChannelLogout $backChannelLogout = null,
        bool $requiresPkce = true,
        MfaPolicy $mfaPolicy = MfaPolicy::Optional,
        bool $requiresPushedAuthorizationRequests = false,
        bool $requiresDpop = false,
        ?ClaimMappings $claims = null,
        ?AccentColor $accentColor = null,
        ?InitiateLoginUri $initiateLoginUri = null,
        ?ClientJwks $jwks = null,
        ?RequestObjectAlgorithm $requestObjectAlgorithm = null,
        bool $requiresSignedRequestObject = false,
        ?JwksUri $jwksUri = null,
        ?RequestObjectEncryption $requestObjectEncryption = null,
        ?OrganizationUsage $organizationUsage = null,
    ): self {
        $secretHash = $secretHash === '' ? null : $secretHash;

        if ($connections !== [] && $id->ownership() === Ownership::ThirdParty) {
            throw new InvalidValue(
                'A third-party application lists no connections: it signs people in through the domain '
                . 'connections.',
            );
        }

        if (strlen($name) > self::MAX_NAME_LENGTH) {
            throw new InvalidValue('A client name is at most 120 bytes.');
        }

        // RFC 6749 §2.1: the type is whether the client can keep a credential, so the type,
        // the credential and the authentication method have to tell the same story.
        if ($type === ClientType::Public && ($authMethod->authenticates() || $secretHash !== null)) {
            throw new InvalidValue('A public client has no secret and authenticates with "none".');
        }
        if ($type === ClientType::Confidential && ! $authMethod->authenticates()) {
            throw new InvalidValue('A confidential client authenticates with a secret or with its key.');
        }
        if ($authMethod->usesASecret() && $secretHash === null) {
            throw new InvalidValue('A client that authenticates with a secret has one.');
        }
        // OIDC Core §9: private_key_jwt is verified with the keys the client registered. A secret it may still
        // hold (from before it moved to its key) proves nothing: a client authenticates with its own method only.
        if ($authMethod === ClientAuthMethod::PrivateKeyJwt && $jwks === null && $jwksUri === null) {
            throw new InvalidValue('A client that authenticates with its key registers it (jwks or jwks_uri).');
        }

        foreach ($redirectUris as $redirectUri) {
            // RFC 6749 §3.1.2: the redirection endpoint URI must not include a fragment.
            if ($redirectUri->hasFragment()) {
                throw new InvalidValue('A redirect URI must not contain a fragment.');
            }
        }
        foreach ($postLogoutRedirectUris as $postLogoutRedirectUri) {
            // `state` is appended to it as a query parameter, which a fragment would swallow.
            if ($postLogoutRedirectUri->hasFragment()) {
                throw new InvalidValue('A post-logout redirect URI must not contain a fragment.');
            }
        }

        // A code can only be delivered by redirect, and is worth nothing without the
        // grant that redeems it — and the reverse: the grant needs a way to get codes.
        $asksForCodes = in_array(ResponseType::Code, $responseTypes, true);
        $redeemsCodes = in_array(GrantType::AuthorizationCode, $grantTypes, true);
        if (($asksForCodes || $redeemsCodes) && $redirectUris === []) {
            throw new InvalidValue('A client that may ask for a code needs at least one redirect URI.');
        }
        if ($asksForCodes !== $redeemsCodes) {
            throw new InvalidValue(
                'The "code" response type and the "authorization_code" grant go together: '
                . 'one issues what the other redeems.',
            );
        }

        // A refresh token is only ever issued with a person's tokens — from a code or a
        // device — so without one of those grants it would have nothing to refresh.
        if (
            in_array(GrantType::RefreshToken, $grantTypes, true)
            && ! array_any($grantTypes, static fn (GrantType $grant): bool => $grant->actsForAPerson())
        ) {
            throw new InvalidValue(
                'The refresh token grant needs the "authorization_code" or the device code grant: it '
                . 'refreshes what those issue.',
            );
        }

        // A device code is approved by whoever types its user code, so a stranger's device
        // asking for access is a phishing kit waiting to happen: the grant is the operator's
        // applications' only.
        if (in_array(GrantType::DeviceCode, $grantTypes, true) && $id->ownership() === Ownership::ThirdParty) {
            throw new InvalidValue('The device code grant is available to first-party applications only.');
        }

        // OAuth 2.1 §7.5.1: the exception is for a client that authenticates — a public
        // client's codes would be anybody's.
        if (! $requiresPkce && $type !== ClientType::Confidential) {
            throw new InvalidValue('Only a confidential client can do without PKCE.');
        }

        // RFC 6749 §4.4: the client credentials grant is for clients that can keep a secret.
        if (in_array(GrantType::ClientCredentials, $grantTypes, true) && $type !== ClientType::Confidential) {
            throw new InvalidValue('The client credentials grant is available to confidential clients only.');
        }

        if ($claims !== null && ! $claims->isEmpty() && $id->ownership() === Ownership::ThirdParty) {
            throw new InvalidValue('A third-party application takes no custom claims: no consent screen names them.');
        }

        // RFC 7591 §2: "The jwks_uri and jwks parameters MUST NOT both be present in the same request or
        // response." One place to read a client's keys from, never two to disagree.
        if ($jwks !== null && $jwksUri !== null) {
            throw new InvalidValue(
                'A client registers its keys (jwks) or where it publishes them (jwks_uri), never both.',
            );
        }
        // RFC 9101 §10.5: a client whose requests must be signed has keys to verify them with
        // (docs/design/signed-authorization-requests.md §4).
        if ($requiresSignedRequestObject && $jwks === null && $jwksUri === null) {
            throw new InvalidValue(
                'A client that requires signed request objects registers the keys that verify them.',
            );
        }
        // RFC 8725 §3.1: the algorithm it pins is one at least one of its keys can verify.
        if ($requestObjectAlgorithm !== null && $jwks !== null && ! $jwks->hasKeyFor($requestObjectAlgorithm)) {
            throw new InvalidValue("None of the client's keys suits its request object signing algorithm.");
        }

        return new self(
            $id,
            $name,
            $type,
            $authMethod,
            $secretHash,
            $redirectUris,
            array_values(array_unique($grantTypes, SORT_REGULAR)),
            array_values(array_unique($responseTypes, SORT_REGULAR)),
            $createdAt,
            $postLogoutRedirectUris,
            self::sorted($connections),
            $backChannelLogout,
            $requiresPkce,
            $mfaPolicy,
            $requiresPushedAuthorizationRequests,
            $requiresDpop,
            $claims ?? ClaimMappings::none(),
            $accentColor,
            $initiateLoginUri,
            $jwks,
            $requestObjectAlgorithm,
            $requiresSignedRequestObject,
            $jwksUri,
            $requestObjectEncryption,
            $organizationUsage ?? OrganizationUsage::Deny,
        );
    }

    /**
     * The same client, its users signing in through exactly `$connections`.
     *
     * @param list<ConnectionName> $connections
     *
     * @throws InvalidValue When the client is third-party.
     */
    public function withConnections(array $connections): self
    {
        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $this->secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $connections,
            $this->backChannelLogout,
            $this->requiresPkce,
            $this->mfaPolicy,
            $this->requiresPushedAuthorizationRequests,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /** The same client, its authorization requests naming an organisation as `$usage` says. */
    public function withOrganizationUsage(OrganizationUsage $usage): self
    {
        return clone($this, ['organizationUsage' => $usage]);
    }

    /** The same client, in this colour on the sign-in pages, or in this server's own (null). */
    public function withAccentColor(?AccentColor $accentColor): self
    {
        return clone($this, ['accentColor' => $accentColor]);
    }

    /**
     * The same client, starting its sign-ins at `$initiateLoginUri`, or registering no such address (null).
     */
    public function withInitiateLoginUri(?InitiateLoginUri $initiateLoginUri): self
    {
        return clone($this, ['initiateLoginUri' => $initiateLoginUri]);
    }

    /**
     * The same client, verifying what it signs with `$jwks` or the keys at `$jwksUri` (neither: no keys),
     * its request objects signed with `$algorithm` only (null: any its keys suit), and required to sign its
     * authorization requests or not (RFC 9101 §10.5; docs/design/signed-authorization-requests.md §4).
     *
     * @throws InvalidValue When both key sources are given, signed requests are required without keys, or
     *                      no held key suits the algorithm.
     */
    public function withRequestObjects(
        ?ClientJwks $jwks,
        ?RequestObjectAlgorithm $algorithm,
        bool $requiresSigned,
        ?JwksUri $jwksUri = null,
    ): self {
        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $this->secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $this->connections,
            $this->backChannelLogout,
            $this->requiresPkce,
            $this->mfaPolicy,
            $this->requiresPushedAuthorizationRequests,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $jwks,
            $algorithm,
            $requiresSigned,
            $jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * The same client, declaring what it encrypts its request objects with, or nothing (null: any accepted;
     * docs/design/encrypted-request-objects.md §5.3).
     */
    public function withRequestObjectEncryption(?RequestObjectEncryption $encryption): self
    {
        return clone($this, ['requestObjectEncryption' => $encryption]);
    }

    /**
     * The same client, with these custom claims in its ID tokens and userinfo answers
     * (docs/design/custom-claims.md).
     *
     * @throws InvalidValue For a third-party application: no consent screen would name them.
     */
    public function withClaims(ClaimMappings $claims): self
    {
        if (! $claims->isEmpty() && ! $this->isFirstParty()) {
            throw new InvalidValue('A third-party application takes no custom claims: no consent screen names them.');
        }

        return clone($this, ['claims' => $claims]);
    }

    /** Whether it has keys to verify what it signs: held here (`jwks`) or published (`jwks_uri`). */
    public function hasKeys(): bool
    {
        return $this->jwks !== null || $this->jwksUri !== null;
    }

    /** Whether it lists `$connection` among those its users may sign in through. */
    public function enables(ConnectionName $connection): bool
    {
        return array_any(
            $this->connections,
            static fn (ConnectionName $enabled): bool => $enabled->equals($connection),
        );
    }

    /**
     * The same client with a new registration — name, redirect URIs, grants, response
     * types and authentication method — checked by the same rules as a new one, so that
     * an edit cannot leave behind a client no flow could serve.
     *
     * The type is not among them: switching between public and confidential changes
     * how the client proves itself, which is a different client.
     *
     * @param list<Url>          $redirectUris
     * @param list<GrantType>    $grantTypes
     * @param list<ResponseType> $responseTypes
     * @param list<Url>|null     $postLogoutRedirectUris Null keeps the registered ones.
     *
     * @throws InvalidValue
     */
    public function reconfigure(
        string $name,
        array $redirectUris,
        array $grantTypes,
        array $responseTypes,
        ClientAuthMethod $authMethod,
        ?array $postLogoutRedirectUris = null,
    ): self {
        return self::register(
            $this->id,
            $name,
            $this->type,
            $authMethod,
            $this->secretHash,
            $redirectUris,
            $grantTypes,
            $responseTypes,
            $this->createdAt,
            $postLogoutRedirectUris ?? $this->postLogoutRedirectUris,
            $this->connections,
            $this->backChannelLogout,
            $this->requiresPkce,
            $this->mfaPolicy,
            $this->requiresPushedAuthorizationRequests,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * The same client told — or no longer told — when a session it signed in through ends.
     */
    public function withBackChannelLogout(?BackChannelLogout $backChannelLogout): self
    {
        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $this->secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $this->connections,
            $backChannelLogout,
            $this->requiresPkce,
            $this->mfaPolicy,
            $this->requiresPushedAuthorizationRequests,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * The same client, required to use PKCE or relieved of it.
     *
     * @throws InvalidValue When a public client would be relieved of it.
     */
    public function withPkceRequired(bool $required): self
    {
        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $this->secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $this->connections,
            $this->backChannelLogout,
            $required,
            $this->mfaPolicy,
            $this->requiresPushedAuthorizationRequests,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * The same client, taking its users in on one factor or not, from the next authorization on.
     */
    public function requiringMfa(MfaPolicy $policy): self
    {
        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $this->secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $this->connections,
            $this->backChannelLogout,
            $this->requiresPkce,
            $policy,
            $this->requiresPushedAuthorizationRequests,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * The same client, its authorization requests required to be pushed first (RFC 9126 §6) or not.
     */
    public function withPushedAuthorizationRequestsRequired(bool $required): self
    {
        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $this->secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $this->connections,
            $this->backChannelLogout,
            $this->requiresPkce,
            $this->mfaPolicy,
            $required,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * The same client, required to bind every token it is issued to a DPoP key (RFC 9449 §5.2) or
     * not, from its next token request on.
     */
    public function withDpopRequired(bool $required): self
    {
        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $this->secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $this->connections,
            $this->backChannelLogout,
            $this->requiresPkce,
            $this->mfaPolicy,
            $this->requiresPushedAuthorizationRequests,
            $required,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * The same client with a new secret: the old one stops working at once.
     *
     * @param non-empty-string $secretHash A hash from the password hasher.
     *
     * @throws InvalidValue When the client is public: it has no secret to replace.
     */
    public function withSecretHash(#[\SensitiveParameter] string $secretHash): self
    {
        if ($this->type !== ClientType::Confidential) {
            throw new InvalidValue('Only a confidential client has a secret to rotate.');
        }

        return self::register(
            $this->id,
            $this->name,
            $this->type,
            $this->authMethod,
            $secretHash,
            $this->redirectUris,
            $this->grantTypes,
            $this->responseTypes,
            $this->createdAt,
            $this->postLogoutRedirectUris,
            $this->connections,
            $this->backChannelLogout,
            $this->requiresPkce,
            $this->mfaPolicy,
            $this->requiresPushedAuthorizationRequests,
            $this->requiresDpop,
            $this->claims,
            $this->accentColor,
            $this->initiateLoginUri,
            $this->jwks,
            $this->requestObjectAlgorithm,
            $this->requiresSignedRequestObject,
            $this->jwksUri,
            $this->requestObjectEncryption,
            $this->organizationUsage,
        );
    }

    /**
     * Whether `$redirectUri` is one this client registered — by exact string match.
     *
     * No prefix, wildcard, or normalisation matching: those are the classic route to an
     * open redirect and, with it, authorization code exfiltration (OAuth 2.1 §2.3.1).
     *
     * The one exception is RFC 8252 §7.3's: a native application receives its response on a loopback
     * port it picks when it runs, so a **public** client's redirect URI registered on `127.0.0.1` or
     * `[::1]` without a port matches the same URI with any port. Everything else — the scheme, the
     * host, the path, the query — still matches byte for byte: the port is the only thing allowed to
     * differ, and it is compared as it was written, never parsed into something else.
     */
    public function hasRedirectUri(string $redirectUri): bool
    {
        return array_any(
            $this->redirectUris,
            fn (Url $registered): bool => $registered->value === $redirectUri
                || $this->matchesOnAnyLoopbackPort($registered, $redirectUri),
        );
    }

    /** RFC 8252 §7.3: the registered loopback URI, with a port the request chose inserted. */
    private function matchesOnAnyLoopbackPort(Url $registered, string $requested): bool
    {
        $authority = $this->portlessLoopbackAuthority($registered);
        if ($authority === null) {
            return false;
        }
        $rest = substr($registered->value, strlen($authority));
        $pattern = '/^' . preg_quote($authority, '/') . ':(?<port>[1-9][0-9]{0,4})' . preg_quote($rest, '/') . '$/D';

        return preg_match($pattern, $requested, $match) === 1 && (int) $match['port'] <= 65535;
    }

    /**
     * The loopback authority a public client's redirect URI was registered on without a port, or null
     * when the URI is anything else: another host, a port of its own, a confidential client's.
     */
    private function portlessLoopbackAuthority(Url $registered): ?string
    {
        if ($this->type !== ClientType::Public) {
            return null;
        }
        foreach (self::LOOPBACK_AUTHORITIES as $authority) {
            if (! str_starts_with($registered->value, $authority)) {
                continue;
            }
            $next = substr($registered->value, strlen($authority), 1);

            // Right after the host: a path, a query or nothing. A colon is a port of its own.
            return $next === '' || $next === '/' || $next === '?' ? $authority : null;
        }

        return null;
    }

    /**
     * Whether `$uri` is a post-logout redirect URI this client registered — by exact
     * string match, like a redirect URI (RP-Initiated Logout 1.0 §3.1).
     */
    public function hasPostLogoutRedirectUri(string $uri): bool
    {
        return array_any(
            $this->postLogoutRedirectUris,
            static fn (Url $registered): bool => $registered->value === $uri,
        );
    }

    /**
     * The origins the registered redirect URIs point at, each once, in registration order.
     * @return list<string>
     */
    public function redirectOrigins(): array
    {
        // A loopback URI that matches on any port (RFC 8252 §7.3) is reached on a port only the request
        // knows: as a CSP source, its origin takes any port.
        $origins = array_map(
            fn (Url $uri): string => $this->portlessLoopbackAuthority($uri) === null
                ? $uri->origin()
                : $uri->origin() . ':*',
            $this->redirectUris,
        );

        return array_values(array_unique($origins));
    }

    /**
     * Where a browser may legitimately end up after a form on a sign-in page for this client: the
     * redirect origins, then the origin of its sign-in start address, which a sign-in submitted after
     * the request expired is sent to (#219). The login page lists them in its CSP `form-action`,
     * because Chromium applies that directive to the whole redirect chain of a form submission.
     *
     * @return list<string>
     */
    public function formOrigins(): array
    {
        $origins = $this->redirectOrigins();
        if ($this->initiateLoginUri !== null) {
            $origins[] = $this->initiateLoginUri->uri->origin();
        }

        return array_values(array_unique($origins));
    }

    /** The redirect URI used when a request names none — only when exactly one is registered. */
    public function soleRedirectUri(): ?Url
    {
        return count($this->redirectUris) === 1 ? $this->redirectUris[0] : null;
    }

    public function mayUseGrant(GrantType $grantType): bool
    {
        return in_array($grantType, $this->grantTypes, true);
    }

    public function mayUseResponseType(ResponseType $responseType): bool
    {
        return in_array($responseType, $this->responseTypes, true);
    }

    public function isPublic(): bool
    {
        return $this->type === ClientType::Public;
    }

    /** Who runs it — fixed at registration, written into its id. */
    public function ownership(): Ownership
    {
        return $this->id->ownership();
    }

    /** Whether the operator of this server runs it; see {@see Ownership}. */
    public function isFirstParty(): bool
    {
        return $this->ownership() === Ownership::FirstParty;
    }

    /**
     * @param list<ConnectionName> $connections
     *
     * @return list<ConnectionName>
     */
    private static function sorted(array $connections): array
    {
        $byName = [];
        foreach ($connections as $connection) {
            $byName[$connection->value] = $connection;
        }
        ksort($byName, SORT_STRING);

        return array_values($byName);
    }

    /**
     * The stored hash of the client secret, for the hasher to verify against; null for
     * a public client, which has none.
     *
     * @return non-empty-string|null
     */
    public function secretHash(): ?string
    {
        return $this->secretHash;
    }
}
