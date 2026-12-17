<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Domain\Branding\Branding;
use Clavia\Application\Audit\AuditEventDocument;
use Clavia\Application\Connection\Saml\ServiceProviderKeyRotation;
use Clavia\Application\Management\ClientGrants\DescribedClientGrant;
use Clavia\Application\Management\ClientRegistration\RegistrationPolicy;
use Clavia\Application\Management\Clients\ClientWithSecret;
use Clavia\Application\Management\Clients\DescribedClient;
use Clavia\Application\Management\Connections\DescribedConnection;
use Clavia\Application\Management\Connections\PasswordScreening;
use Clavia\Application\Management\InitialAccessTokens\IssuedInitialAccessToken;
use Clavia\Application\Management\Roles\DescribedPermission;
use Clavia\Application\Management\Roles\DescribedRole;
use Clavia\Application\Management\Roles\EffectivePermission;
use Clavia\Application\Management\Roles\ListedRole;
use Clavia\Application\Management\Users\DescribedConsent;
use Clavia\Application\Management\Users\ManagedSession;
use Clavia\Application\Management\Users\ManagedUser;
use Clavia\Application\Management\Webhooks\WebhookWithSecret;
use Clavia\Application\Oidc\Keys\EncryptionRotation;
use Clavia\Application\Oidc\Keys\ListedEncryptionKey;
use Clavia\Application\Oidc\Keys\ListedSigningKey;
use Clavia\Application\Oidc\Keys\RevocationPreview;
use Clavia\Application\Oidc\Keys\Rotation;
use Clavia\Application\Tenancy\DescribedTenant;
use Clavia\Domain\Audit\AuditEvent;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Authentication\Passkey\Passkey;
use Clavia\Domain\Claims\ClaimMapping;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\Registration\ClientRegistration;
use Clavia\Domain\Client\Registration\InitialAccessToken;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Provisioning\ProvisioningToken;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\Saml\SamlCertificate;
use Clavia\Domain\Connection\Saml\ServiceProviderKey;
use Clavia\Domain\Identity\ExternalIdentity;
use Clavia\Domain\Identity\Jobs\LineError;
use Clavia\Domain\Identity\Jobs\UserJob;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\ResourceServer\Permission;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\Url;
use Clavia\Domain\Webhook\WebhookDelivery;
use Clavia\Domain\Webhook\WebhookEndpoint;
use DateTimeImmutable;
use DateTimeZone;
use LogicException;

/**
 * The JSON shape of each resource, as `docs/openapi/management-api.yaml` describes it
 * (`User`, `Client`, `ClientWithSecret`, `ResourceServer`, `Role`, `RoleWithPermissions`,
 * `EffectivePermission`, `UserConsent`, `Connection`, `Identity`, the `…Page` envelopes).
 *
 * What is left out is left out on purpose: a password hash or a client secret hash is
 * never part of a resource, and a client secret appears only in {@see self::clientWithSecret()}.
 */
final class ManagementViews
{
    private function __construct()
    {
    }

    /**
     * @template T
     *
     * @param Page<T>                          $page
     * @param callable(T): array<string, mixed> $item
     *
     * @return array{items: list<array<string, mixed>>, total: int, page: int, per_page: int}
     */
    public static function page(Page $page, callable $item): array
    {
        return [
            'items' => array_map($item, $page->items),
            'total' => $page->total,
            'page' => $page->request->page,
            'per_page' => $page->request->perPage,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function user(ManagedUser $managed): array
    {
        $user = $managed->user;
        $profile = $user->profile();
        $passwordChangedAt = $user->passwordChangedAt();

        return [
            'id' => $user->id->value,
            'connection' => $user->connection->value,
            'email' => $user->email,
            'email_verified' => $user->isEmailVerified(),
            'is_active' => $user->isActive(),
            'has_password' => $user->passwordHash() !== null,
            'password_changed_at' => $passwordChangedAt === null ? null : self::instant($passwordChangedAt),
            'mfa_enrolled' => $managed->mfaEnrolled,
            'passkey_count' => $managed->passkeyCount,
            'name' => $profile->name,
            'given_name' => $profile->givenName,
            'family_name' => $profile->familyName,
            'nickname' => $profile->nickname,
            'picture' => $profile->picture?->value,
            'locale' => $profile->locale,
            'created_at' => self::instant($user->createdAt),
            'updated_at' => self::instant($user->updatedAt()),
            // An object, `{}` when empty: decoded as objects, so JSON keeps it one.
            'app_metadata' => json_decode($user->appMetadata()->toJson(), false, 64, JSON_THROW_ON_ERROR),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function client(DescribedClient $described): array
    {
        return self::clientOf($described->client, $described->registration, $described->logoVersion);
    }

    /**
     * @return array<string, mixed>
     */
    public static function clientWithSecret(ClientWithSecret $registered, ?ClientRegistration $registration): array
    {
        return self::clientOf($registered->client, $registration) + ['client_secret' => $registered->secret];
    }

    /**
     * @return array<string, mixed>
     */
    private static function clientOf(
        Client $client,
        ?ClientRegistration $registration,
        ?string $logoVersion = null,
    ): array {
        return [
            'client_id' => $client->id->value,
            'name' => $client->name,
            'client_type' => $client->type->value,
            'token_endpoint_auth_method' => $client->authMethod->value,
            'redirect_uris' => array_map(static fn (Url $uri): string => $uri->value, $client->redirectUris),
            'grant_types' => array_map(static fn (GrantType $type): string => $type->value, $client->grantTypes),
            'response_types' => array_map(
                static fn (ResponseType $type): string => $type->value,
                $client->responseTypes,
            ),
            'post_logout_redirect_uris' => array_map(
                static fn (Url $uri): string => $uri->value,
                $client->postLogoutRedirectUris,
            ),
            'is_first_party' => $client->isFirstParty(),
            'connections' => array_map(
                static fn (ConnectionName $connection): string => $connection->value,
                $client->connections,
            ),
            'backchannel_logout_uri' => $client->backChannelLogout?->uri->value,
            'backchannel_logout_session_required' => $client->backChannelLogout->sessionRequired ?? false,
            'require_pkce' => $client->requiresPkce,
            'mfa_policy' => $client->mfaPolicy->value,
            'require_pushed_authorization_requests' => $client->requiresPushedAuthorizationRequests,
            'dpop_bound_access_tokens' => $client->requiresDpop,
            'organization_usage' => $client->organizationUsage->value,
            // Branding on the sign-in pages (#25): the logo is read at GET …/logo, named by its version.
            'accent_color' => $client->accentColor?->hex,
            'logo_version' => $logoVersion,
            // OpenID Connect Registration 1.0 §2: where a person whose sign-in request expired is sent (#219).
            'initiate_login_uri' => $client->initiateLoginUri?->uri->value,
            // RFC 7591 §2, RFC 9101 §10.5: the public keys its request objects are verified with, shown as kept.
            'jwks' => $client->jwks?->toArray(),
            'request_object_signing_alg' => $client->requestObjectAlgorithm?->value,
            'request_object_encryption_alg' => $client->requestObjectEncryption?->algorithm->value,
            'request_object_encryption_enc' => $client->requestObjectEncryption?->encryption?->value,
            'require_signed_request_object' => $client->requiresSignedRequestObject,
            'jwks_uri' => $client->jwksUri?->uri->value,
            // RFC 7591: which initial access token let it in, and when; null for the operator's own.
            'claims' => array_map(
                static fn (ClaimMapping $mapping): array => $mapping->toArray(),
                $client->claims->mappings,
            ),
            'registration' => $registration === null ? null : [
                'access' => $registration->access->value,
                'initial_access_token_id' => $registration->initialAccessTokenId?->value,
                'registered_at' => self::instant($registration->registeredAt),
            ],
            'created_at' => self::instant($client->createdAt),
        ];
    }

    /**
     * A client grant with its API's audience, whether the API is a system one (granted from the shell
     * only), and the scopes a token can carry now (docs/design/client-grants.md §6).
     *
     * @return array<string, mixed>
     */
    public static function clientGrant(DescribedClientGrant $described): array
    {
        $grant = $described->grant;

        return [
            'client_id' => $grant->clientId->value,
            'resource_server_id' => $grant->resourceServerId->value,
            'audience' => $described->resourceServer->identifier->value,
            'subject_type' => $grant->subject->value,
            'is_system' => $described->resourceServer->isSystem,
            'scopes' => $grant->scopes->toList(),
            'grantable' => $described->grantable()->toList(),
            'created_at' => self::instant($grant->createdAt),
            'updated_at' => self::instant($grant->updatedAt),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function resourceServer(ResourceServer $api): array
    {
        return [
            'id' => $api->id->value,
            'identifier' => $api->identifier->value,
            'name' => $api->name,
            'permissions' => array_map(
                static fn (Permission $permission): array => [
                    'value' => $permission->value->value,
                    'description' => $permission->description,
                ],
                $api->permissions,
            ),
            'is_system' => $api->isSystem,
            'enforce_policies' => $api->enforcePolicies,
            'allow_skipping_consent' => $api->allowSkippingConsent,
            'allow_openly_registered_clients' => $api->allowOpenlyRegisteredClients,
            'user_access' => $api->userAccess->value,
            'access_token_format' => $api->accessTokenFormat->value,
            'mfa_policy' => $api->mfaPolicy->value,
            'created_at' => self::instant($api->createdAt),
            'claims' => array_map(
                static fn (ClaimMapping $mapping): array => $mapping->toArray(),
                $api->claims->mappings,
            ),
        ];
    }

    /**
     * An API's fine-grained authorization: on or off, its store, the model in force (as the operator
     * wrote it, decoded with its objects kept objects, so `{}` is not sent back as `[]`), and the
     * clients speaking for it.
     *
     * @return array<string, mixed>
     *
     * @throws LogicException When the API has none: the use case answers 404 first.
     */
    public static function authorization(ResourceServer $api): array
    {
        $settings = $api->authorization ?? throw new LogicException('The API has no fine-grained authorization.');

        return [
            'enabled' => $settings->enabled,
            'store_id' => $settings->store->value,
            'model_id' => $settings->modelId->value,
            'model' => json_decode($settings->model->json, false, 64, JSON_THROW_ON_ERROR),
            'clients' => array_map(static fn (ClientId $client): string => $client->value, $settings->clients),
            'denial_reasons' => $settings->denialReasons,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function branding(Branding $branding): array
    {
        return [
            'display_name' => $branding->name?->value,
            'accent_color' => $branding->accentColor?->hex,
            'page_background' => [
                'light' => $branding->lightBackground?->hex,
                'dark' => $branding->darkBackground?->hex,
            ],
            'logo_version' => $branding->logoVersion,
            'css_version' => $branding->cssVersion,
        ];
    }

    /**
     * An organisation's look: its display name, which is its look's name, then its own values.
     *
     * @return array<string, mixed>
     */
    public static function organizationBranding(Organization $organization, Branding $branding): array
    {
        return [
            'display_name' => $organization->displayName,
            'accent_color' => $branding->accentColor?->hex,
            'page_background' => [
                'light' => $branding->lightBackground?->hex,
                'dark' => $branding->darkBackground?->hex,
            ],
            'logo_version' => $branding->logoVersion,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function organization(Organization $organization): array
    {
        return [
            'id' => $organization->id->value,
            'name' => $organization->name->value,
            'display_name' => $organization->displayName,
            'metadata' => json_decode($organization->metadata->toJson(), false, 64, JSON_THROW_ON_ERROR),
            'created_at' => self::instant($organization->createdAt),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function role(Role $role): array
    {
        return [
            'id' => $role->id->value,
            'name' => $role->name,
            'description' => $role->description,
            'provisionable' => $role->provisionable,
            'created_at' => self::instant($role->createdAt),
        ];
    }

    /**
     * A role in the list of roles: with how many hold it.
     *
     * @return array<string, mixed>
     */
    public static function listedRole(ListedRole $listed): array
    {
        return self::role($listed->role) + ['user_count' => $listed->userCount];
    }

    /**
     * @return array<string, mixed>
     */
    public static function roleWithPermissions(DescribedRole $described): array
    {
        return self::role($described->role) + [
            'user_count' => $described->userCount,
            'permissions' => array_map(self::rolePermission(...), $described->permissions),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function effectivePermission(EffectivePermission $effective): array
    {
        return self::rolePermission($effective->permission) + [
            'roles' => array_map(
                static fn (Role $role): array => ['id' => $role->id->value, 'name' => $role->name],
                $effective->roles,
            ),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function consent(DescribedConsent $described): array
    {
        $scopes = $described->consent->scope->toList();
        sort($scopes);

        return [
            'client_id' => $described->client->id->value,
            'client_name' => $described->client->name,
            'is_first_party' => $described->client->isFirstParty(),
            'audience' => $described->audience?->value,
            'scopes' => $scopes,
            'granted_at' => self::instant($described->consent->grantedAt),
            'updated_at' => self::instant($described->consent->updatedAt),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function session(ManagedSession $managed): array
    {
        $session = $managed->session;

        return [
            'sid' => $session->sid,
            'created_at' => self::instant($session->authenticatedAt),
            'expires_at' => self::instant($session->expiresAt),
            'amr' => array_map(static fn (AuthenticationMethod $method): string => $method->value, $session->methods),
            'connection' => $session->connection->value,
            'clients' => array_map(
                static fn (Client $client): array => ['client_id' => $client->id->value, 'name' => $client->name],
                $managed->clients,
            ),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function connection(DescribedConnection $described): array
    {
        $connection = $described->connection;

        return [
            'name' => $connection->name->value,
            'display_name' => $connection->displayName,
            'strategy' => $connection->strategy->value,
            'is_enabled' => $connection->isEnabled,
            'is_domain_connection' => $connection->isDomainConnection,
            'allow_sign_up' => $connection->allowsSignUp,
            'require_verified_email' => $connection->requiresVerifiedEmail,
            'require_provisioning' => $connection->requiresProvisioning,
            'offer_passkeys' => $connection->offersPasskeys,
            'configured' => $described->configured,
            'usable' => $described->usable,
            // The secret is never part of it: stored encrypted, sent only to the provider.
            'oidc_issuer' => $connection->oidc?->issuer->value,
            'oidc_client_id' => $connection->oidc?->clientId,
            'oidc_scope' => $connection->oidc?->scope->toString(),
            'saml' => self::saml($described),
            'created_at' => self::instant($connection->createdAt),
        ];
    }

    /**
     * A SAML connection's identity provider (its certificates by fingerprint and stated expiry, read
     * only), its options, and what to give the identity provider's administrator.
     *
     * @return array<string, mixed>|null
     */
    private static function saml(DescribedConnection $described): ?array
    {
        $saml = $described->connection->saml;
        $provider = $described->serviceProvider;
        if ($saml === null || $provider === null) {
            return null;
        }

        return [
            'entity_id' => $saml->entityId,
            'sso_url' => $saml->singleSignOnUrl->value,
            'metadata_url' => $saml->metadataUrl?->value,
            'certificates' => array_map(static fn (SamlCertificate $certificate): array => [
                'sha256' => $certificate->fingerprint,
                'not_after' => $certificate->notAfter === null ? null : self::instant($certificate->notAfter),
            ], $saml->certificates),
            ...$saml->options->toArray(),
            'service_provider' => [
                'entity_id' => $provider->entityId,
                'acs_url' => $provider->assertionConsumerServiceUrl,
                'metadata_url' => $provider->metadataUrl,
                'warning' => $provider->warning,
            ],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function identity(ExternalIdentity $identity): array
    {
        return [
            'connection' => $identity->provider->value,
            'subject' => $identity->subject,
            'email' => $identity->email,
            'linked_at' => self::instant($identity->linkedAt),
        ];
    }

    /**
     * A passkey as an operator sees it: what it is called, synced or device-bound, its maker, and
     * when it was added and used. Never its credential id or its key.
     *
     * @return array<string, mixed>
     */
    public static function passkey(Passkey $passkey): array
    {
        return [
            'id' => $passkey->id->value,
            'name' => $passkey->name->value,
            'synced' => $passkey->isSynced(),
            'backed_up' => $passkey->backedUp,
            'aaguid' => $passkey->aaguid?->value,
            'created_at' => self::instant($passkey->createdAt),
            'last_used_at' => $passkey->lastUsedAt === null ? null : self::instant($passkey->lastUsedAt),
        ];
    }

    /**
     * An initial access token, its state told at `$now`. Never its value: that is not kept.
     *
     * @return array<string, mixed>
     */
    public static function initialAccessToken(InitialAccessToken $token, DateTimeImmutable $now): array
    {
        return [
            'id' => $token->id->value,
            'description' => $token->description,
            'created_at' => self::instant($token->createdAt),
            'expires_at' => self::instant($token->expiresAt),
            'max_uses' => $token->maxUses,
            'uses' => $token->uses,
            'state' => $token->stateAt($now)->value,
            'revoked_at' => $token->revokedAt === null ? null : self::instant($token->revokedAt),
        ];
    }

    /**
     * Whether a new password is checked against breached passwords.
     *
     * @return array<string, mixed>
     */
    public static function passwordScreening(PasswordScreening $screening): array
    {
        return ['breached_password_check' => $screening->breachedPasswordCheck];
    }

    /**
     * How clients may register themselves, and how many days the ones never used are kept.
     *
     * @return array<string, mixed>
     */
    public static function registrationPolicy(RegistrationPolicy $policy): array
    {
        return [
            'mode' => $policy->mode->value,
            'unused_lifetime_days' => $policy->unusedLifetimeDays,
            'open_unused_lifetime_days' => $policy->openUnusedLifetimeDays,
            'open_idle_lifetime_days' => $policy->openIdleLifetimeDays,
        ];
    }

    /**
     * A provisioning token, its state told at `$now`, flagged within thirty days of its expiry.
     * Never its value: that is not kept.
     *
     * @return array<string, mixed>
     */
    public static function provisioningToken(ProvisioningToken $token, DateTimeImmutable $now): array
    {
        return [
            'id' => $token->id->value,
            'connection' => $token->connection->value,
            'description' => $token->description,
            'created_at' => self::instant($token->createdAt),
            'expires_at' => self::instant($token->expiresAt),
            'expiring_soon' => $token->isExpiringSoonAt($now),
            'state' => $token->stateAt($now)->value,
            'revoked_at' => $token->revokedAt === null ? null : self::instant($token->revokedAt),
            'subject_attribute' => $token->subjectAttribute->value,
            'addresses_trusted' => $token->addressesTrusted,
            'delete_deactivates' => $token->deleteDeactivates,
        ];
    }

    /**
     * An initial access token just issued, with its value, the one time it is shown.
     *
     * @return array<string, mixed>
     */
    public static function issuedInitialAccessToken(IssuedInitialAccessToken $issued, DateTimeImmutable $now): array
    {
        return self::initialAccessToken($issued->token, $now) + ['token' => $issued->secret];
    }

    /**
     * A signing key as an operator sees it: its `kid`, algorithm and place in the rotation, and its
     * self-signed certificate with the fingerprints a relying party is configured with (null for a key
     * retired before it was given one). Never private material: the private key never leaves the
     * signing backend, and the certificate holds only the public key, which the JWKS publishes anyway.
     *
     * @return array<string, mixed>
     */
    public static function signingKey(ListedSigningKey $listed): array
    {
        $key = $listed->key;
        $activatedAt = $key->activatedAt();
        $retiredAt = $key->retiredAt();
        $until = $key->publishedUntil();
        $revokedAt = $key->revokedAt();

        $certificate = $listed->certificate;

        return [
            'kid' => $key->kid(),
            'algorithm' => $key->algorithm()->value,
            'status' => $key->status()->value,
            'published' => $listed->published,
            'created_at' => self::instant($key->createdAt),
            'activated_at' => $activatedAt === null ? null : self::instant($activatedAt),
            'retired_at' => $retiredAt === null ? null : self::instant($retiredAt),
            'published_until' => $until === null ? null : self::instant($until),
            'revoked_at' => $revokedAt === null ? null : self::instant($revokedAt),
            'certificate' => $certificate?->base64(),
            'certificate_sha1' => $certificate?->sha1(),
            'certificate_sha256' => $certificate?->sha256(),
            'certificate_valid_until' => $certificate === null ? null : self::instant($certificate->validUntil),
        ];
    }

    /**
     * A signing key in the list: {@see self::signingKey()}, and for the active key when it would leave the JWKS were
     * the keys rotated now (`retires_until`, null on every other key).
     *
     * @return array<string, mixed>
     */
    public static function listedSigningKey(ListedSigningKey $listed): array
    {
        $until = $listed->retiresUntil;

        return self::signingKey($listed) + ['retires_until' => $until === null ? null : self::instant($until)];
    }

    /**
     * What revoking a key now would revoke: the live access tokens recorded with its `kid`, counted exactly, and those
     * recorded before the `kid` was kept, estimated by when the key signed.
     *
     * @return array<string, mixed>
     */
    public static function revocationPreview(RevocationPreview $preview): array
    {
        return [
            'kid' => $preview->key->kid(),
            'status' => $preview->key->status()->value,
            'signed_from' => $preview->signedFrom === null ? null : self::instant($preview->signedFrom),
            'signed_until' => $preview->signedUntil === null ? null : self::instant($preview->signedUntil),
            'access_tokens' => [
                'exact' => $preview->tokens->exact,
                'estimated' => $preview->tokens->estimated,
            ],
        ];
    }

    /**
     * What a rotation did: the key that signs now, the one it replaced, which stays published for the
     * grace period, and the new next key.
     *
     * @return array<string, mixed>
     */
    public static function rotation(Rotation $rotation): array
    {
        return [
            'active' => self::signingKey(new ListedSigningKey($rotation->active, true, $rotation->activeCertificate)),
            'retired' => $rotation->retired === null
                ? null
                : self::signingKey(new ListedSigningKey($rotation->retired, true, $rotation->retiredCertificate)),
            'next' => self::signingKey(new ListedSigningKey($rotation->next, true, $rotation->nextCertificate)),
            'revoked' => array_map(
                static fn (SigningKey $key): array => self::signingKey(new ListedSigningKey($key, false)),
                $rotation->revoked,
            ),
        ];
    }

    /**
     * An encryption key as an operator sees it (docs/design/encrypted-request-objects.md §6): its `kid`, its place in
     * the rotation, whether it is published and still decrypts, never its private half.
     *
     * @return array<string, mixed>
     */
    public static function encryptionKey(ListedEncryptionKey $listed): array
    {
        $key = $listed->key;
        $activatedAt = $key->activatedAt();
        $retiredAt = $key->retiredAt();
        $until = $key->decryptsUntil();

        return [
            'kid' => $key->kid(),
            'algorithm' => EncryptionJwk::ALGORITHM,
            'bits' => $key->publicJwk->bits(),
            'status' => $key->status()->value,
            'published' => $listed->published,
            'decrypts' => $listed->decrypts,
            'created_at' => self::instant($key->createdAt),
            'activated_at' => $activatedAt === null ? null : self::instant($activatedAt),
            'retired_at' => $retiredAt === null ? null : self::instant($retiredAt),
            'decrypts_until' => $until === null ? null : self::instant($until),
        ];
    }

    /**
     * What an encryption key rotation did: the key clients encrypt to now, the one it replaced (which still decrypts
     * for its grace), and the new next key.
     *
     * @return array<string, mixed>
     */
    public static function encryptionRotation(EncryptionRotation $rotation): array
    {
        return [
            'active' => self::encryptionKey(new ListedEncryptionKey($rotation->active, true, true)),
            'retired' => $rotation->retired === null
                ? null
                : self::encryptionKey(new ListedEncryptionKey($rotation->retired, false, true)),
            'next' => self::encryptionKey(new ListedEncryptionKey($rotation->next, true, true)),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private static function rolePermission(DescribedPermission $permission): array
    {
        return [
            'resource_server_id' => $permission->resourceServerId->value,
            'resource_server_identifier' => $permission->resourceServerIdentifier->value,
            'value' => $permission->value,
            'description' => $permission->description,
        ];
    }

    /** RFC 3339, in UTC, to the second. */
    /**
     * @return array<string, mixed>
     */
    public static function auditEvent(AuditEvent $event): array
    {
        // The one rendering, shared with webhook deliveries.
        return AuditEventDocument::of($event);
    }

    /**
     * A bulk job: where it stands, and for an import its report — counts, and each refused line by
     * number and reason. Never its input.
     *
     * @return array<string, mixed>
     */
    public static function userJob(UserJob $job): array
    {
        $at = static fn (?DateTimeImmutable $instant): ?string => $instant === null ? null : self::instant($instant);

        return [
            'id' => $job->id->value,
            'type' => $job->kind->value,
            'status' => $job->status()->value,
            'connection' => $job->connection->value,
            'created_at' => self::instant($job->createdAt),
            'started_at' => $at($job->startedAt()),
            'finished_at' => $at($job->finishedAt()),
            'summary' => ['total' => $job->total(), 'created' => $job->created(), 'failed' => $job->failed()],
            'errors' => array_map(
                static fn (LineError $error): array => [
                    'line' => $error->line,
                    'error' => $error->error,
                    'detail' => $error->detail,
                ],
                $job->errors(),
            ),
            'failure' => $job->failure(),
        ];
    }

    /**
     * An endpoint, never its secret: its URL, what it listens to, whether it is on (and if not, why
     * and since when), and until when the secret before the last rotation still signs.
     *
     * @return array<string, mixed>
     */
    public static function webhook(WebhookEndpoint $endpoint): array
    {
        return [
            'id' => $endpoint->id->value,
            'url' => $endpoint->url->value,
            'description' => $endpoint->description,
            'events' => $endpoint->events->toStrings(),
            'is_enabled' => $endpoint->isEnabled,
            'disabled_reason' => $endpoint->disabledReason?->value,
            'disabled_at' => $endpoint->disabledAt === null ? null : self::instant($endpoint->disabledAt),
            'failing_since' => $endpoint->failingSince === null ? null : self::instant($endpoint->failingSince),
            'previous_secret_until' => $endpoint->previousSecretUntil === null
                ? null
                : self::instant($endpoint->previousSecretUntil),
            'created_at' => self::instant($endpoint->createdAt),
            'updated_at' => self::instant($endpoint->updatedAt),
        ];
    }

    /** @return array<string, mixed> One delivery, as the log shows it: never a body. */
    public static function webhookDelivery(WebhookDelivery $delivery): array
    {
        return [
            'id' => $delivery->id->value,
            'event_id' => $delivery->auditEventId->value,
            'event_type' => $delivery->eventType->value,
            'status' => $delivery->status->value,
            'attempts' => $delivery->attempts,
            'next_attempt_at' => $delivery->endedAt === null ? self::instant($delivery->nextAttemptAt) : null,
            'last_status_code' => $delivery->lastStatusCode,
            'last_duration_ms' => $delivery->lastDurationMs,
            'last_failure' => $delivery->lastFailure?->value,
            'created_at' => self::instant($delivery->createdAt),
            'ended_at' => $delivery->endedAt === null ? null : self::instant($delivery->endedAt),
        ];
    }

    /**
     * An endpoint with its new secret: the one answer that carries it.
     *
     * @return array<string, mixed>
     */
    public static function webhookWithSecret(WebhookWithSecret $created): array
    {
        return self::webhook($created->endpoint) + ['secret' => $created->secret->reveal()];
    }

    /**
     * A SAML service provider key: its certificate (public, what an identity provider pins) and its
     * place in the rotation; never its private half.
     *
     * @return array<string, mixed>
     */
    public static function samlKey(ServiceProviderKey $key): array
    {
        return [
            'kid' => $key->kid,
            'usage' => $key->usage->value,
            'status' => $key->status->value,
            'certificate' => $key->certificate,
            'certificate_sha256' => $key->fingerprint(),
            'valid_until' => self::instant($key->validUntil),
            'created_at' => self::instant($key->createdAt),
            'promoted_at' => $key->promotedAt === null ? null : self::instant($key->promotedAt),
            'retired_at' => $key->retiredAt === null ? null : self::instant($key->retiredAt),
        ];
    }

    /** @return array<string, mixed> */
    public static function samlKeyRotation(ServiceProviderKeyRotation $rotation): array
    {
        return [
            'step' => $rotation->step->value,
            'promotes_at' => $rotation->promotesAt === null ? null : self::instant($rotation->promotesAt),
            'keys' => array_map(self::samlKey(...), $rotation->keys->keys),
        ];
    }

    /**
     * A tenant, with the hosts and the issuer it is served at (docs/design/multi-tenancy.md §6.1).
     *
     * @return array<string, mixed>
     */
    public static function tenant(DescribedTenant $described): array
    {
        $tenant = $described->tenant;

        return [
            'id' => $tenant->id->value,
            'slug' => $tenant->slug?->value,
            'name' => $tenant->name->value,
            'system' => $tenant->isSystem(),
            'issuer' => $described->hosts->issuer,
            'hosts' => ['auth' => $described->hosts->authHost, 'management' => $described->hosts->managementHost],
            'created_at' => self::instant($tenant->createdAt),
        ];
    }

    public static function instant(DateTimeImmutable $instant): string
    {
        return $instant->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
    }
}
