<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management;

/**
 * The permissions the Management API defines: a verb on a resource, in the convention
 * the hosted providers use (`read:users`, `delete:clients`).
 *
 * One list, used twice: it is what `clavia management-api:register` writes onto the
 * Management API's own registration, and it is what each operation of the API
 * requires — the OpenAPI document names them, and a test keeps the two identical. That
 * is what stops an operation from demanding a permission nobody can be granted.
 *
 * `read` covers listing and fetching one: they disclose the same facts.
 *
 * `create:user_tickets` is a ticket in Auth0's sense: a one-time link mailed to a person, here to
 * choose a password. It is its own permission because it reaches the person's mailbox, not
 * their record, and `update:users` never suffices.
 *
 * `create:signing_keys` rotates the signing key (a rotation makes a new one), as the hosted
 * providers name it; `delete:signing_keys` revokes one (docs/design/signing-key-rotation.md §2), alone
 * or within *rotate and revoke*, which needs both: revoking breaks every token the key signed, so an
 * operator who may rotate on a schedule need not be able to. Nothing in this API reads, exports or
 * deletes key material.
 *
 * `read:relationships` reads an API's relationship graph and tries its decisions
 * (docs/design/fine-grained-authorization.md §5.6): the API's data about people, asked about anyone,
 * so not part of `read:resource_servers`, which is configuration.
 *
 * `update:roles` is the one to guard most carefully: it can attach any permission on any
 * API to a role and give that role to anyone, the caller included. Giving somebody a role
 * needs it wherever that happens — on the role or on the account — and `update:users`
 * never suffices.
 */
enum ManagementPermission: string
{
    case ReadUsers = 'read:users';
    case CreateUsers = 'create:users';
    case UpdateUsers = 'update:users';
    case DeleteUsers = 'delete:users';
    /**
     * Writing an account's application metadata, which claim mappings copy into tokens and APIs
     * authorize on: granting access, which `update:users` (a name, an address) does not imply.
     */
    case UpdateUsersAppMetadata = 'update:users_app_metadata';
    case ReadClients = 'read:clients';
    case CreateClients = 'create:clients';
    case UpdateClients = 'update:clients';
    case DeleteClients = 'delete:clients';
    /**
     * Reading which machine clients may call which APIs, as themselves (docs/design/client-grants.md):
     * access rather than configuration, so neither `read:clients` nor `read:resource_servers` covers it.
     */
    case ReadClientGrants = 'read:client_grants';
    /**
     * Writing them, which only a person may do and never on a system API (docs/design/client-grants.md §2): a
     * machine's own token carrying it writes nothing. No stronger than `update:roles`, which can already give
     * anyone, the caller included, any permission on any API.
     */
    case UpdateClientGrants = 'update:client_grants';
    case ReadResourceServers = 'read:resource_servers';
    case CreateResourceServers = 'create:resource_servers';
    case UpdateResourceServers = 'update:resource_servers';
    case DeleteResourceServers = 'delete:resource_servers';
    case ReadRelationships = 'read:relationships';
    case ReadRoles = 'read:roles';
    case CreateRoles = 'create:roles';
    case UpdateRoles = 'update:roles';
    case DeleteRoles = 'delete:roles';
    case ReadConnections = 'read:connections';
    case CreateConnections = 'create:connections';
    case UpdateConnections = 'update:connections';
    case DeleteConnections = 'delete:connections';
    case CreateUserTickets = 'create:user_tickets';
    case ReadAuditEvents = 'read:audit_events';
    case ReadSigningKeys = 'read:signing_keys';
    case CreateSigningKeys = 'create:signing_keys';
    case DeleteSigningKeys = 'delete:signing_keys';
    case ReadInitialAccessTokens = 'read:initial_access_tokens';
    case CreateInitialAccessTokens = 'create:initial_access_tokens';
    case DeleteInitialAccessTokens = 'delete:initial_access_tokens';
    case ReadProvisioningTokens = 'read:provisioning_tokens';
    case CreateProvisioningTokens = 'create:provisioning_tokens';
    case DeleteProvisioningTokens = 'delete:provisioning_tokens';
    case ReadWebhooks = 'read:webhooks';
    case CreateWebhooks = 'create:webhooks';
    case UpdateWebhooks = 'update:webhooks';
    case DeleteWebhooks = 'delete:webhooks';
    /**
     * The tenants of the instance (docs/design/multi-tenancy.md §6.1): the system tenant's Management API
     * alone holds these four, and their operations answer on its management host alone.
     */
    case ReadTenants = 'read:tenants';
    case CreateTenants = 'create:tenants';
    case UpdateTenants = 'update:tenants';
    case DeleteTenants = 'delete:tenants';
    /** The tenant's organisations and their members (docs/design/multi-tenancy-organisations.md §2). */
    case ReadOrganizations = 'read:organizations';
    case CreateOrganizations = 'create:organizations';
    case UpdateOrganizations = 'update:organizations';
    case DeleteOrganizations = 'delete:organizations';
    /** The tenant's look on its sign-in pages (docs/design/multi-tenancy-organisations.md §2, *Branding*). */
    case ReadBranding = 'read:branding';
    case UpdateBranding = 'update:branding';
    /**
     * The tenant's custom domains, its sign-in pages on hosts of its own (docs/design/multi-tenancy-organisations.md
     * §2, *Custom domains*): adding one and proving it are `create`.
     */
    case ReadCustomDomains = 'read:custom_domains';
    case CreateCustomDomains = 'create:custom_domains';
    case DeleteCustomDomains = 'delete:custom_domains';

    /** A sentence for the permission, shown wherever one is assigned. */
    /**
     * Whether this permission is needed by a field of an operation rather than by the operation
     * (`app_metadata` on `PATCH /api/v1/users/{user_id}`): OpenAPI's security requirements cannot say
     * "only when this is sent", so its handler checks it, and the document says so in the
     * operation's description.
     */
    public function isRequiredByAField(): bool
    {
        return $this === self::UpdateUsersAppMetadata;
    }

    /** Whether only the system tenant's Management API holds this permission: the tenants' lifecycle. */
    public function isTheSystemTenants(): bool
    {
        return in_array(
            $this,
            [self::ReadTenants, self::CreateTenants, self::UpdateTenants, self::DeleteTenants],
            true,
        );
    }

    public function description(): string
    {
        [$verb, $resource] = explode(':', $this->value, 2) + [1 => ''];

        return match ($verb) {
            'read' => 'View',
            'create' => 'Create',
            'update' => 'Modify',
            default => 'Delete',
        } . ' ' . match ($resource) {
            'users' => 'end users',
            'users_app_metadata' => 'the application metadata of end users',
            'clients' => 'client applications',
            'client_grants' => 'which machine applications may call which APIs',
            'roles' => 'roles and who holds them',
            'connections' => 'the ways users sign in',
            'user_tickets' => 'links for end users to choose a password',
            'audit_events' => 'the audit trail',
            'signing_keys' => 'the keys tokens are signed with',
            'webhooks' => 'the endpoints audit events are sent to',
            'provisioning_tokens' => 'the tokens directories provision accounts with',
            'relationships' => 'the relationships of APIs, and what they decide',
            'tenants' => 'the tenants of this instance',
            'organizations' => 'organizations and who belongs to them',
            'branding' => "the look of this tenant's sign-in pages",
            'custom_domains' => "the domains this tenant's sign-in pages are served on",
            default => 'APIs',
        };
    }
}
