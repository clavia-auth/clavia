<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Audit\Trail;

use Clavia\Application\Audit\Audit;
use Clavia\Application\Event\EventSubscriber;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\Audit\AuditTarget;
use Clavia\Domain\Client\Event\ClientChanged;
use Clavia\Domain\Client\Event\ClientConnectionsChanged;
use Clavia\Domain\Client\Event\ClientDeleted;
use Clavia\Domain\Client\Event\ClientLogoChanged;
use Clavia\Domain\Client\Event\ClientLogoRemoved;
use Clavia\Domain\Client\Event\ClientRegistered;
use Clavia\Domain\Client\Event\ClientSecretRotated;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\Registration\Event\InitialAccessTokenIssued;
use Clavia\Domain\Client\Registration\Event\InitialAccessTokenRevoked;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\Event\ConnectionChanged;
use Clavia\Domain\Connection\Event\ConnectionCreated;
use Clavia\Domain\Connection\Event\ConnectionDeleted;
use Clavia\Domain\Connection\Saml\Event\ServiceProviderKeysGenerated;
use Clavia\Domain\Connection\Saml\Event\ServiceProviderKeysRotated;
use Clavia\Domain\Oidc\Event\EncryptionKeyCreated;
use Clavia\Domain\Oidc\Event\EncryptionKeyRotated;
use Clavia\Domain\Oidc\Event\SigningKeyCreated;
use Clavia\Domain\Oidc\Event\SigningKeyRevoked;
use Clavia\Domain\Oidc\Event\SigningKeyRotated;
use Clavia\Domain\Provisioning\Event\ProvisioningTokenIssued;
use Clavia\Domain\Provisioning\Event\ProvisioningTokenRevoked;
use Clavia\Domain\ResourceServer\Event\ClientAccessGranted;
use Clavia\Domain\ResourceServer\Event\ClientAccessRevoked;
use Clavia\Domain\Authorization\Event\AuthorizationDisabled;
use Clavia\Domain\Authorization\Event\AuthorizationEnabled;
use Clavia\Domain\Authorization\Event\AuthorizationModelWritten;
use Clavia\Domain\ResourceServer\Event\ResourceServerChanged;
use Clavia\Domain\ResourceServer\Event\ResourceServerDeleted;
use Clavia\Domain\ResourceServer\Event\ResourceServerRegistered;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\Event\CustomDomainCreated;
use Clavia\Domain\Tenancy\Event\CustomDomainDeleted;
use Clavia\Domain\Tenancy\Event\CustomDomainLapsed;
use Clavia\Domain\Tenancy\Event\CustomDomainVerified;
use Clavia\Domain\Tenancy\Event\TenantCreated;
use Clavia\Domain\Tenancy\Event\TenantDeleted;
use Clavia\Domain\Tenancy\Event\TenantKeysChanged;
use Clavia\Domain\Tenancy\Event\TenantRenamed;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Branding\Event\BrandingChanged;
use Clavia\Domain\Webhook\Event\WebhookChanged;
use Clavia\Domain\Webhook\Event\WebhookCreated;
use Clavia\Domain\Webhook\Event\WebhookDeleted;
use Clavia\Domain\Webhook\Event\WebhookDisabled;
use Clavia\Domain\Webhook\Event\WebhookEnabled;
use Clavia\Domain\Webhook\Event\WebhookSecretRotated;
use Clavia\Domain\Webhook\Event\WebhookTested;
use Clavia\Domain\Webhook\WebhookDisabledReason;
use Clavia\Domain\Webhook\WebhookEndpoint;

/**
 * Applications, APIs, client grants, connections, signing keys and initial access tokens — in the
 * audit trail.
 *
 * The actor is the request's caller: an operator through the dashboard, a machine client
 * holding a Management API token, or the system at the console. A change lists what it
 * touched, never the values: a secret, a redirect URI or a provider's client secret
 * never reaches the trail.
 */
final readonly class ConfigurationTrail implements EventSubscriber
{
    public function __construct(private Audit $audit)
    {
    }

    #[\Override]
    public function subscriptions(): array
    {
        return [
            ClientRegistered::class => $this->clientRegistered(...),
            ClientChanged::class => $this->clientChanged(...),
            ClientConnectionsChanged::class => $this->clientConnectionsChanged(...),
            ClientSecretRotated::class => $this->clientSecretRotated(...),
            ClientLogoChanged::class => $this->clientLogoChanged(...),
            ClientLogoRemoved::class => $this->clientLogoRemoved(...),
            ClientDeleted::class => $this->clientDeleted(...),
            ResourceServerRegistered::class => $this->resourceServerRegistered(...),
            ResourceServerChanged::class => $this->resourceServerChanged(...),
            ResourceServerDeleted::class => $this->resourceServerDeleted(...),
            AuthorizationEnabled::class => $this->authorizationEnabled(...),
            AuthorizationDisabled::class => $this->authorizationDisabled(...),
            AuthorizationModelWritten::class => $this->authorizationModelWritten(...),
            ClientAccessGranted::class => $this->clientAccessGranted(...),
            ClientAccessRevoked::class => $this->clientAccessRevoked(...),
            ConnectionCreated::class => $this->connectionCreated(...),
            ConnectionChanged::class => $this->connectionChanged(...),
            ConnectionDeleted::class => $this->connectionDeleted(...),
            SigningKeyCreated::class => $this->signingKeyCreated(...),
            SigningKeyRotated::class => $this->signingKeyRotated(...),
            SigningKeyRevoked::class => $this->signingKeyRevoked(...),
            EncryptionKeyCreated::class => $this->encryptionKeyCreated(...),
            EncryptionKeyRotated::class => $this->encryptionKeyRotated(...),
            ServiceProviderKeysGenerated::class => $this->serviceProviderKeysGenerated(...),
            ServiceProviderKeysRotated::class => $this->serviceProviderKeysRotated(...),
            InitialAccessTokenIssued::class => $this->initialAccessTokenIssued(...),
            InitialAccessTokenRevoked::class => $this->initialAccessTokenRevoked(...),
            ProvisioningTokenIssued::class => $this->provisioningTokenIssued(...),
            ProvisioningTokenRevoked::class => $this->provisioningTokenRevoked(...),
            WebhookCreated::class => $this->webhookCreated(...),
            WebhookChanged::class => $this->webhookChanged(...),
            WebhookDeleted::class => $this->webhookDeleted(...),
            WebhookSecretRotated::class => $this->webhookSecretRotated(...),
            WebhookTested::class => $this->webhookTested(...),
            WebhookDisabled::class => $this->webhookDisabled(...),
            WebhookEnabled::class => $this->webhookEnabled(...),
            TenantCreated::class => $this->tenantCreated(...),
            TenantRenamed::class => $this->tenantRenamed(...),
            TenantDeleted::class => $this->tenantDeleted(...),
            TenantKeysChanged::class => $this->tenantKeysChanged(...),
            BrandingChanged::class => $this->brandingChanged(...),
            CustomDomainCreated::class => $this->customDomainCreated(...),
            CustomDomainVerified::class => $this->customDomainVerified(...),
            CustomDomainLapsed::class => $this->customDomainLapsed(...),
            CustomDomainDeleted::class => $this->customDomainDeleted(...),
        ];
    }

    private function clientRegistered(ClientRegistered $event): void
    {
        $client = $event->client;
        $detail = [
            'name' => $client->name,
            'client_type' => $client->type->value,
            'first_party' => $client->isFirstParty(),
            'grant_types' => array_map(static fn (GrantType $grant): string => $grant->value, $client->grantTypes),
        ];
        if ($event->access !== null) {
            // A client that registered itself (RFC 7591): how it came in, and which token let it in, if any.
            $detail['access'] = $event->access->value;
        }
        if ($event->registeredWith !== null) {
            $detail['registered_with'] = $event->registeredWith->value;
        }
        $this->audit->record(AuditEventType::ClientCreated, AuditTarget::client($client->id), $detail);
    }

    private function clientChanged(ClientChanged $event): void
    {
        $this->audit->record(AuditEventType::ClientUpdated, AuditTarget::client($event->clientId), [
            'fields' => $event->changed,
        ]);
    }

    private function clientConnectionsChanged(ClientConnectionsChanged $event): void
    {
        $this->audit->record(AuditEventType::ClientUpdated, AuditTarget::client($event->clientId), [
            'fields' => ['connections'],
            'connections' => array_map(static fn (ConnectionName $name): string => $name->value, $event->connections),
        ]);
    }

    /** A logo is a change to the application like any other: the field, never the image. */
    private function clientLogoChanged(ClientLogoChanged $event): void
    {
        $this->audit->record(AuditEventType::ClientUpdated, AuditTarget::client($event->clientId), [
            'fields' => ['logo'],
        ]);
    }

    private function clientLogoRemoved(ClientLogoRemoved $event): void
    {
        $this->audit->record(AuditEventType::ClientUpdated, AuditTarget::client($event->clientId), [
            'fields' => ['logo'],
            'removed' => true,
        ]);
    }

    private function clientSecretRotated(ClientSecretRotated $event): void
    {
        $this->audit->record(AuditEventType::ClientSecretRotated, AuditTarget::client($event->clientId));
    }

    private function clientDeleted(ClientDeleted $event): void
    {
        $this->audit->record(AuditEventType::ClientDeleted, AuditTarget::client($event->client->id), [
            'name' => $event->client->name,
        ]);
    }

    private function resourceServerRegistered(ResourceServerRegistered $event): void
    {
        $api = $event->resourceServer;
        $this->audit->record(AuditEventType::ResourceServerCreated, AuditTarget::resourceServer($api->id), [
            'identifier' => $api->identifier->value,
        ]);
    }

    private function resourceServerChanged(ResourceServerChanged $event): void
    {
        $this->audit->record(
            AuditEventType::ResourceServerUpdated,
            AuditTarget::resourceServer($event->resourceServerId),
            ['fields' => $event->changed],
        );
    }

    private function resourceServerDeleted(ResourceServerDeleted $event): void
    {
        $api = $event->resourceServer;
        $this->audit->record(AuditEventType::ResourceServerDeleted, AuditTarget::resourceServer($api->id), [
            'identifier' => $api->identifier->value,
        ]);
    }

    private function authorizationEnabled(AuthorizationEnabled $event): void
    {
        $this->audit->record(
            AuditEventType::AuthorizationEnabled,
            AuditTarget::resourceServer($event->resourceServerId),
            ['store' => $event->store->value],
        );
    }

    private function authorizationDisabled(AuthorizationDisabled $event): void
    {
        $this->audit->record(
            AuditEventType::AuthorizationDisabled,
            AuditTarget::resourceServer($event->resourceServerId),
            ['store_deleted' => $event->storeDeleted],
        );
    }

    /** The model's id, never its content: the model is read where it is kept. */
    private function authorizationModelWritten(AuthorizationModelWritten $event): void
    {
        $this->audit->record(
            AuditEventType::AuthorizationModelWritten,
            AuditTarget::resourceServer($event->resourceServerId),
            ['model' => $event->model->value],
        );
    }

    private function clientAccessGranted(ClientAccessGranted $event): void
    {
        $this->audit->record(AuditEventType::ClientGranted, AuditTarget::client($event->grant->clientId), [
            'audience' => $event->audience->value,
            'scope' => $event->grant->scopes->toString(),
            // What it held before, so a narrowing reads as one; null for a first grant.
            'previous_scope' => $event->previous?->toString(),
            // As itself, or for the people it acts for (docs/design/user-grants.md §6).
            'subject_type' => $event->grant->subject->value,
        ]);
    }

    private function clientAccessRevoked(ClientAccessRevoked $event): void
    {
        $this->audit->record(AuditEventType::ClientGrantRevoked, AuditTarget::client($event->clientId), [
            'audience' => $event->audience->value,
            'previous_scope' => $event->previous->toString(),
            'subject_type' => $event->subject->value,
        ]);
    }

    private function connectionCreated(ConnectionCreated $event): void
    {
        $connection = $event->connection;
        $this->audit->record(AuditEventType::ConnectionCreated, AuditTarget::connection($connection->name), [
            'strategy' => $connection->strategy->value,
        ]);
    }

    private function connectionChanged(ConnectionChanged $event): void
    {
        $this->audit->record(AuditEventType::ConnectionUpdated, AuditTarget::connection($event->name), [
            'fields' => $event->changed,
        ]);
    }

    private function connectionDeleted(ConnectionDeleted $event): void
    {
        $this->audit->record(AuditEventType::ConnectionDeleted, AuditTarget::connection($event->name));
    }

    private function signingKeyCreated(SigningKeyCreated $event): void
    {
        $this->audit->record(AuditEventType::SigningKeyCreated, AuditTarget::signingKey($event->key->kid()), [
            'algorithm' => $event->key->algorithm()->value,
            'status' => $event->key->status()->value,
        ]);
    }

    private function signingKeyRotated(SigningKeyRotated $event): void
    {
        $this->audit->record(AuditEventType::SigningKeyRotated, AuditTarget::signingKey($event->active->kid()), [
            'algorithm' => $event->active->algorithm()->value,
            'retired_kid' => $event->retired?->kid(),
            'next_kid' => $event->next->kid(),
            'revoked' => $event->revoked,
        ]);
    }

    private function encryptionKeyCreated(EncryptionKeyCreated $event): void
    {
        $this->audit->record(AuditEventType::EncryptionKeyCreated, AuditTarget::encryptionKey($event->key->kid()), [
            'status' => $event->key->status()->value,
        ]);
    }

    private function encryptionKeyRotated(EncryptionKeyRotated $event): void
    {
        $this->audit->record(AuditEventType::EncryptionKeyRotated, AuditTarget::encryptionKey($event->active->kid()), [
            'retired_kid' => $event->retired?->kid(),
            'next_kid' => $event->next->kid(),
        ]);
    }

    private function signingKeyRevoked(SigningKeyRevoked $event): void
    {
        $this->audit->record(AuditEventType::SigningKeyRevoked, AuditTarget::signingKey($event->key->kid()), [
            'algorithm' => $event->key->algorithm()->value,
            'within_rotation' => $event->withinRotation,
            'jwts_revoked' => $event->tokensRevoked,
        ]);
    }

    private function serviceProviderKeysGenerated(ServiceProviderKeysGenerated $event): void
    {
        $this->audit->record(AuditEventType::SamlKeyGenerated, AuditTarget::samlKey($event->signing->kid), [
            'encryption_kid' => $event->encryption->kid,
        ]);
    }

    private function serviceProviderKeysRotated(ServiceProviderKeysRotated $event): void
    {
        $this->audit->record(AuditEventType::SamlKeyRotated, AuditTarget::samlKey($event->signing->kid), [
            'step' => $event->promoted ? 'promoted' : 'introduced',
            'encryption_kid' => $event->encryption->kid,
        ]);
    }

    private function initialAccessTokenIssued(InitialAccessTokenIssued $event): void
    {
        $token = $event->token;
        $this->audit->record(AuditEventType::InitialAccessTokenIssued, AuditTarget::initialAccessToken($token->id), [
            'description' => $token->description,
            'max_uses' => $token->maxUses,
        ]);
    }

    private function initialAccessTokenRevoked(InitialAccessTokenRevoked $event): void
    {
        $this->audit->record(
            AuditEventType::InitialAccessTokenRevoked,
            AuditTarget::initialAccessToken($event->token->id),
            ['uses' => $event->token->uses],
        );
    }

    /** The connection it reaches and the options, never the secret. */
    private function provisioningTokenIssued(ProvisioningTokenIssued $event): void
    {
        $token = $event->token;
        $this->audit->record(AuditEventType::ProvisioningTokenIssued, AuditTarget::provisioningToken($token->id), [
            'connection' => $token->connection->value,
            'description' => $token->description,
            'subject_attribute' => $token->subjectAttribute->value,
            'addresses_trusted' => $token->addressesTrusted,
            'delete_deactivates' => $token->deleteDeactivates,
        ]);
    }

    private function provisioningTokenRevoked(ProvisioningTokenRevoked $event): void
    {
        $this->audit->record(
            AuditEventType::ProvisioningTokenRevoked,
            AuditTarget::provisioningToken($event->token->id),
            ['connection' => $event->token->connection->value],
        );
    }

    /** The host only, not the path, which can carry a receiver's own token; never the secret. */
    private function webhookCreated(WebhookCreated $event): void
    {
        $endpoint = $event->endpoint;
        $this->audit->record(AuditEventType::WebhookCreated, AuditTarget::webhook($endpoint->id), [
            'host' => $endpoint->url->host(),
            'events' => $endpoint->events->toStrings(),
        ]);
    }

    private function webhookChanged(WebhookChanged $event): void
    {
        $this->audit->record(AuditEventType::WebhookUpdated, AuditTarget::webhook($event->id), [
            'fields' => $event->changed,
        ]);
    }

    private function webhookDeleted(WebhookDeleted $event): void
    {
        $this->audit->record(AuditEventType::WebhookDeleted, AuditTarget::webhook($event->endpoint->id), [
            'host' => $event->endpoint->url->host(),
        ]);
    }

    private function webhookSecretRotated(WebhookSecretRotated $event): void
    {
        $this->audit->record(AuditEventType::WebhookSecretRotated, AuditTarget::webhook($event->id));
    }

    /** The outbox sends this one to its target alone. */
    private function webhookTested(WebhookTested $event): void
    {
        $this->audit->record(AuditEventType::WebhookTested, AuditTarget::webhook($event->id));
    }

    /** Why it went off: an operator's switch, or the worker's after five days of failures. */
    private function webhookDisabled(WebhookDisabled $event): void
    {
        $this->audit->record(
            AuditEventType::WebhookDisabled,
            AuditTarget::webhook($event->id),
            $event->reason === WebhookDisabledReason::Failing
                ? ['reason' => $event->reason->value, 'days' => WebhookEndpoint::DEAD_AFTER_DAYS]
                : ['reason' => $event->reason->value],
        );
    }

    private function webhookEnabled(WebhookEnabled $event): void
    {
        $this->audit->record(AuditEventType::WebhookEnabled, AuditTarget::webhook($event->id));
    }

    /** In the system tenant's trail, whose scope makes, renames and deletes tenants. */
    private function tenantCreated(TenantCreated $event): void
    {
        $this->audit->record(AuditEventType::TenantCreated, AuditTarget::tenant($event->tenant->id), [
            'slug' => (string) $event->tenant->slug?->value,
            'name' => $event->tenant->name->value,
        ]);
    }

    private function tenantRenamed(TenantRenamed $event): void
    {
        $this->audit->record(AuditEventType::TenantUpdated, AuditTarget::tenant($event->tenant->id), [
            'fields' => ['name'],
        ]);
    }

    /** The tenant's look, or an organisation's: the values that moved, never what they became. */
    private function brandingChanged(BrandingChanged $event): void
    {
        $target = $event->organization === null
            ? AuditTarget::tenant($event->tenant)
            : AuditTarget::organization($event->organization);
        $this->audit->record(AuditEventType::BrandingUpdated, $target, ['fields' => $event->fields]);
    }

    private function customDomainCreated(CustomDomainCreated $event): void
    {
        $this->customDomain(AuditEventType::CustomDomainCreated, $event->domain);
    }

    private function customDomainVerified(CustomDomainVerified $event): void
    {
        $this->customDomain(AuditEventType::CustomDomainVerified, $event->domain);
    }

    /** By the system: `domains:check` switched it off. */
    private function customDomainLapsed(CustomDomainLapsed $event): void
    {
        $this->customDomain(AuditEventType::CustomDomainLapsed, $event->domain);
    }

    private function customDomainDeleted(CustomDomainDeleted $event): void
    {
        $this->customDomain(AuditEventType::CustomDomainDeleted, $event->domain);
    }

    /** A custom domain's step: its name, which DNS publishes, never its challenge. */
    private function customDomain(AuditEventType $type, CustomDomain $domain): void
    {
        $this->audit->record($type, AuditTarget::customDomain($domain->id), ['domain' => $domain->name->value]);
    }

    /** Which keys a tenant keeps at the provider (#519): the usages changed, never a reference. */
    private function tenantKeysChanged(TenantKeysChanged $event): void
    {
        $this->audit->record(AuditEventType::TenantUpdated, AuditTarget::tenant($event->tenant), [
            'fields' => ['keys'],
            'usages' => array_map(static fn (KeyUsage $usage): string => $usage->value, $event->usages),
        ]);
    }

    private function tenantDeleted(TenantDeleted $event): void
    {
        $this->audit->record(AuditEventType::TenantDeleted, AuditTarget::tenant($event->tenant->id), [
            'slug' => (string) $event->tenant->slug?->value,
        ]);
    }
}
