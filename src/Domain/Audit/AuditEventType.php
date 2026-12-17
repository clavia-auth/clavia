<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Audit;

/**
 * What happened. The value is the name the trail and the Management API use:
 * `<subject>.<what happened to it>`, past tense, stable once published.
 */
enum AuditEventType: string
{
    // ── People signing in and out ───────────────────────────────────────────────
    case SignedIn = 'authentication.succeeded';
    case SignInFailed = 'authentication.failed';
    case SessionEnded = 'session.ended';
    case SessionSteppedUp = 'session.stepped_up';
    case MfaEnrolled = 'mfa.enrolled';
    case MfaRemoved = 'mfa.removed';
    case PasskeyRegistered = 'passkey.registered';
    case PasskeyRenamed = 'passkey.renamed';
    case PasskeyRemoved = 'passkey.removed';
    case PasskeyCounterRegressed = 'passkey.counter_regressed';

    // ── What people agree to ────────────────────────────────────────────────────
    case ConsentGiven = 'consent.given';
    case ConsentRefused = 'consent.refused';
    case ConsentWithdrawn = 'consent.withdrawn';
    case DeviceApproved = 'device.approved';
    case DeviceRefused = 'device.refused';

    // ── Tokens ──────────────────────────────────────────────────────────────────
    case TokenIssued = 'token.issued';
    case TokenRevoked = 'token.revoked';
    /** A spent authorization code presented again: what it issued is revoked (RFC 6749 §4.1.2). */
    case CodeReplayed = 'token.code_replayed';
    /** A spent refresh token presented again: its family is revoked (RFC 6749 §10.4). */
    case RefreshTokenReplayed = 'token.refresh_replayed';

    // ── Configuration, through the Management API or the console ───────────────
    case ClientCreated = 'client.created';
    case ClientUpdated = 'client.updated';
    case ClientDeleted = 'client.deleted';
    case ClientSecretRotated = 'client.secret_rotated';
    case ClientGranted = 'client.granted';
    case ClientGrantRevoked = 'client.grant_revoked';
    case UserCreated = 'user.created';
    case UserUpdated = 'user.updated';
    case UserDeleted = 'user.deleted';
    case UserIdentityUnlinked = 'user.identity_unlinked';
    case UserRolesChanged = 'user.roles_changed';
    case UserSignedUp = 'user.signed_up';
    case UserEmailVerified = 'user.email_verified';
    case UserPasswordReset = 'user.password_reset';
    case UserPasswordRemoved = 'user.password_removed';
    case UserPasswordLinkSent = 'user.password_link_sent';
    case UsersExported = 'user.exported';
    case RoleCreated = 'role.created';
    case RoleUpdated = 'role.updated';
    case RoleDeleted = 'role.deleted';
    case ResourceServerCreated = 'resource_server.created';
    case ResourceServerUpdated = 'resource_server.updated';
    case ResourceServerDeleted = 'resource_server.deleted';
    case AuthorizationEnabled = 'resource_server.authorization_enabled';
    case AuthorizationDisabled = 'resource_server.authorization_disabled';
    case AuthorizationModelWritten = 'resource_server.authorization_model_written';
    case ConnectionCreated = 'connection.created';
    case ConnectionUpdated = 'connection.updated';
    case ConnectionDeleted = 'connection.deleted';
    case SigningKeyCreated = 'signing_key.created';
    case SigningKeyRotated = 'signing_key.rotated';
    /** A signing key was withdrawn at once, alone or within a rotation that revoked it. */
    case SigningKeyRevoked = 'signing_key.revoked';
    /** An encryption key for request objects was made, active or next (#395). */
    case EncryptionKeyCreated = 'encryption_key.created';
    /** The encryption keys rotated: the next one took over, the active one retired, a new next one was made. */
    case EncryptionKeyRotated = 'encryption_key.rotated';
    /** The first pair of SAML service provider keys was made. */
    case SamlKeyGenerated = 'saml_key.generated';
    /** A SAML service provider key pair was introduced as next, or promoted to current. */
    case SamlKeyRotated = 'saml_key.rotated';
    case InitialAccessTokenIssued = 'initial_access_token.issued';
    case InitialAccessTokenRevoked = 'initial_access_token.revoked';
    /** A directory may now provision a connection's accounts through SCIM. */
    case ProvisioningTokenIssued = 'provisioning_token.issued';
    case ProvisioningTokenRevoked = 'provisioning_token.revoked';
    case WebhookCreated = 'webhook.created';
    case WebhookUpdated = 'webhook.updated';
    case WebhookDeleted = 'webhook.deleted';
    case WebhookSecretRotated = 'webhook.secret_rotated';
    /** An operator asked for a test delivery: it goes to the endpoint tested, and no other. */
    case WebhookTested = 'webhook.tested';
    /**
     * It was switched off: by an operator (`reason: operator`), or by the worker once every delivery
     * to it had failed for five days running (`reason: failing`).
     */
    case WebhookDisabled = 'webhook.disabled';
    /** An operator switched it on again. */
    case WebhookEnabled = 'webhook.enabled';
    /** A tenant was made, in the system tenant's trail (docs/design/multi-tenancy.md §4). */
    case TenantCreated = 'tenant.created';
    case TenantUpdated = 'tenant.updated';
    /** A tenant and everything of it were deleted. */
    case TenantDeleted = 'tenant.deleted';
    /** An organisation was made in the tenant (docs/design/multi-tenancy-organisations.md §2). */
    case OrganizationCreated = 'organization.created';
    /** Its name, display name or metadata changed: the fields, never their values. */
    case OrganizationUpdated = 'organization.updated';
    /** It was deleted, and its memberships with it. */
    case OrganizationDeleted = 'organization.deleted';
    /** A person joined it. */
    case OrganizationMemberAdded = 'organization.member_added';
    /** A person was taken out of it. */
    case OrganizationMemberRemoved = 'organization.member_removed';
    /** The tenant's look on its sign-in pages changed (#515): the values, never what they became. */
    case BrandingUpdated = 'branding.updated';
    /** A custom domain was added, pending until its record is found (#518): its name, never its challenge. */
    case CustomDomainCreated = 'custom_domain.created';
    /** Its record was found: it serves the tenant from then on. */
    case CustomDomainVerified = 'custom_domain.verified';
    /** Its record stayed missing for seven days: switched off, by the system. */
    case CustomDomainLapsed = 'custom_domain.lapsed';
    /** It was deleted, and serves nothing. */
    case CustomDomainDeleted = 'custom_domain.deleted';
}
