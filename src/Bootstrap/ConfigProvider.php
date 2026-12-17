<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap;

use Clavia\Adapter\Primary\Http\Management\TenantKeysHandler;
use Clavia\Application\Tenancy\ReadTenantKeys;
use Clavia\Application\Tenancy\SetTenantKeys;
use Clavia\Application\Tenancy\ProviderKeySettings;
use Clavia\Application\Port\KeyReferenceCheck;
use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Adapter\Primary\Cli\AssignRoleCommand;
use Clavia\Adapter\Primary\Cli\AuthorizeUrlCommand;
use Clavia\Adapter\Primary\Cli\CheckCustomDomainsCommand;
use Clavia\Adapter\Primary\Cli\ChooseUserAccessCommand;
use Clavia\Adapter\Primary\Cli\CreateMachineClientCommand;
use Clavia\Adapter\Primary\Cli\CreateRoleCommand;
use Clavia\Adapter\Primary\Cli\CreateTenantCommand;
use Clavia\Adapter\Primary\Cli\DatabaseStatusCommand;
use Clavia\Adapter\Primary\Cli\DeleteTenantCommand;
use Clavia\Adapter\Primary\Cli\DeliverWebhooksCommand;
use Clavia\Adapter\Primary\Cli\GenerateEncryptionKeyCommand;
use Clavia\Adapter\Primary\Cli\GenerateEncryptionKeysCommand;
use Clavia\Adapter\Primary\Cli\GenerateServiceProviderKeysCommand;
use Clavia\Adapter\Primary\Cli\GenerateSigningKeyCommand;
use Clavia\Adapter\Primary\Cli\GrantClientAccessCommand;
use Clavia\Adapter\Primary\Cli\ImportUsersFromSqsCommand;
use Clavia\Adapter\Primary\Cli\IssueRegistrationTokenCommand;
use Clavia\Adapter\Primary\Cli\ListEncryptionKeysCommand;
use Clavia\Adapter\Primary\Cli\ListManagementScopesCommand;
use Clavia\Adapter\Primary\Cli\ListRolesCommand;
use Clavia\Adapter\Primary\Cli\ListServiceProviderKeysCommand;
use Clavia\Adapter\Primary\Cli\ListSigningKeysCommand;
use Clavia\Adapter\Primary\Cli\ListTenantsCommand;
use Clavia\Adapter\Primary\Cli\MailOutboxCommand;
use Clavia\Adapter\Primary\Cli\MigrateDatabaseCommand;
use Clavia\Adapter\Primary\Cli\PurgeAuditEventsCommand;
use Clavia\Adapter\Primary\Cli\PurgeUnusedClientsCommand;
use Clavia\Adapter\Primary\Cli\RegisterDashboardClientsCommand;
use Clavia\Adapter\Primary\Cli\RegisterManagementApiCommand;
use Clavia\Adapter\Primary\Cli\ResyncStoreCommand;
use Clavia\Adapter\Primary\Cli\RevokeSigningKeyCommand;
use Clavia\Adapter\Primary\Cli\RotateEncryptionKeyCommand;
use Clavia\Adapter\Primary\Cli\RotateServiceProviderKeysCommand;
use Clavia\Adapter\Primary\Cli\RotateSigningKeyCommand;
use Clavia\Adapter\Primary\Cli\RunJobsCommand;
use Clavia\Adapter\Primary\Cli\SeedDevelopmentDataCommand;
use Clavia\Adapter\Primary\Cli\ShowConfigCommand;
use Clavia\Adapter\Primary\Cli\Sqs\QueueMessagesFactory;
use Clavia\Adapter\Primary\Cli\SyncIdentityFeedCommand;
use Clavia\Adapter\Primary\Cli\TenantWorker;
use Clavia\Adapter\Primary\Http\Access\AccessApiMiddleware;
use Clavia\Adapter\Primary\Http\Access\AccessContract;
use Clavia\Adapter\Primary\Http\Access\AuthZenMetadataHandler;
use Clavia\Adapter\Primary\Http\Access\EvaluationHandler;
use Clavia\Adapter\Primary\Http\Access\RelationshipsHandler;
use Clavia\Adapter\Primary\Http\Access\SearchHandler;
use Clavia\Adapter\Primary\Http\Auth\AuthCookies;
use Clavia\Adapter\Primary\Http\Auth\AuthPageResponder;
use Clavia\Adapter\Primary\Http\Auth\BrandingHandler;
use Clavia\Adapter\Primary\Http\Auth\ConsentHandler;
use Clavia\Adapter\Primary\Http\Auth\DeviceHandler;
use Clavia\Adapter\Primary\Http\Auth\ExternalSignInCallbackHandler;
use Clavia\Adapter\Primary\Http\Auth\ExternalSignInHandler;
use Clavia\Adapter\Primary\Http\Auth\LanguageHandler;
use Clavia\Adapter\Primary\Http\Auth\LoginForm;
use Clavia\Adapter\Primary\Http\Auth\LoginHandler;
use Clavia\Adapter\Primary\Http\Auth\LoginPageHandler;
use Clavia\Adapter\Primary\Http\Auth\LogoutHandler;
use Clavia\Adapter\Primary\Http\Auth\MfaChallengeHandler;
use Clavia\Adapter\Primary\Http\Auth\MfaSettingsHandler;
use Clavia\Adapter\Primary\Http\Auth\OrganizationPickerHandler;
use Clavia\Adapter\Primary\Http\Auth\PasskeySignInHandler;
use Clavia\Adapter\Primary\Http\Auth\PasskeysHandler;
use Clavia\Adapter\Primary\Http\Auth\PasswordForgotHandler;
use Clavia\Adapter\Primary\Http\Auth\PasswordResetHandler;
use Clavia\Adapter\Primary\Http\Auth\PasswordlessCodeHandler;
use Clavia\Adapter\Primary\Http\Auth\PasswordlessLinkHandler;
use Clavia\Adapter\Primary\Http\Auth\PasswordlessStartHandler;
use Clavia\Adapter\Primary\Http\Auth\SameOriginForm;
use Clavia\Adapter\Primary\Http\Auth\Saml\SamlAcsHandler;
use Clavia\Adapter\Primary\Http\Auth\Saml\SamlCompleteHandler;
use Clavia\Adapter\Primary\Http\Auth\Saml\SamlMetadataHandler;
use Clavia\Adapter\Primary\Http\Auth\Saml\SamlSignInHandler;
use Clavia\Adapter\Primary\Http\Auth\SignUpHandler;
use Clavia\Adapter\Primary\Http\Auth\ThemeHandler;
use Clavia\Adapter\Primary\Http\Auth\VerifyEmailHandler;
use Clavia\Adapter\Primary\Http\Management\AuditEventsHandler;
use Clavia\Adapter\Primary\Http\Management\AuthorizationEvaluationHandler;
use Clavia\Adapter\Primary\Http\Management\AuthorizationModelsHandler;
use Clavia\Adapter\Primary\Http\Management\AuthorizationRelationshipsHandler;
use Clavia\Adapter\Primary\Http\Management\ClientConnectionsHandler;
use Clavia\Adapter\Primary\Http\Management\ClientGrantHandler;
use Clavia\Adapter\Primary\Http\Management\ClientGrantsHandler;
use Clavia\Adapter\Primary\Http\Management\ClientHandler;
use Clavia\Adapter\Primary\Http\Management\ClientLogoHandler;
use Clavia\Adapter\Primary\Http\Management\ClientsHandler;
use Clavia\Adapter\Primary\Http\Management\ConnectionHandler;
use Clavia\Adapter\Primary\Http\Management\ConnectionMetadataRefreshHandler;
use Clavia\Adapter\Primary\Http\Management\ConnectionsHandler;
use Clavia\Adapter\Primary\Http\Management\CustomDomainHandler;
use Clavia\Adapter\Primary\Http\Management\CustomDomainView;
use Clavia\Adapter\Primary\Http\Management\CustomDomainsHandler;
use Clavia\Adapter\Primary\Http\Management\EncryptionKeysHandler;
use Clavia\Adapter\Primary\Http\Management\InitialAccessTokenHandler;
use Clavia\Adapter\Primary\Http\Management\InitialAccessTokensHandler;
use Clavia\Adapter\Primary\Http\Management\ManagementApiMiddleware;
use Clavia\Adapter\Primary\Http\Management\ManagementContract;
use Clavia\Adapter\Primary\Http\Management\ManagementResponder;
use Clavia\Adapter\Primary\Http\Management\OrganizationBrandingHandler;
use Clavia\Adapter\Primary\Http\Management\OrganizationBrandingLogoHandler;
use Clavia\Adapter\Primary\Http\Management\OrganizationHandler;
use Clavia\Adapter\Primary\Http\Management\OrganizationMemberRolesHandler;
use Clavia\Adapter\Primary\Http\Management\OrganizationMembersHandler;
use Clavia\Adapter\Primary\Http\Management\OrganizationsHandler;
use Clavia\Adapter\Primary\Http\Management\PasswordScreeningHandler;
use Clavia\Adapter\Primary\Http\Management\PrepareNextEncryptionKeyHandler;
use Clavia\Adapter\Primary\Http\Management\PrepareNextSigningKeyHandler;
use Clavia\Adapter\Primary\Http\Management\ProvisioningTokenHandler;
use Clavia\Adapter\Primary\Http\Management\ProvisioningTokensHandler;
use Clavia\Adapter\Primary\Http\Management\RegistrationPolicyHandler;
use Clavia\Adapter\Primary\Http\Management\ResourceServerAuthorizationHandler;
use Clavia\Adapter\Primary\Http\Management\ResourceServerHandler;
use Clavia\Adapter\Primary\Http\Management\ResourceServersHandler;
use Clavia\Adapter\Primary\Http\Management\RevokeSigningKeyHandler;
use Clavia\Adapter\Primary\Http\Management\RoleHandler;
use Clavia\Adapter\Primary\Http\Management\RoleUsersHandler;
use Clavia\Adapter\Primary\Http\Management\RolesHandler;
use Clavia\Adapter\Primary\Http\Management\RotateClientSecretHandler;
use Clavia\Adapter\Primary\Http\Management\SamlKeysHandler;
use Clavia\Adapter\Primary\Http\Management\SigningKeyRevocationHandler;
use Clavia\Adapter\Primary\Http\Management\SigningKeysHandler;
use Clavia\Adapter\Primary\Http\Management\TenantBrandingCssHandler;
use Clavia\Adapter\Primary\Http\Management\TenantBrandingHandler;
use Clavia\Adapter\Primary\Http\Management\TenantBrandingLogoHandler;
use Clavia\Adapter\Primary\Http\Management\TenantHandler;
use Clavia\Adapter\Primary\Http\Management\TenantsHandler;
use Clavia\Adapter\Primary\Http\Management\UserConsentsHandler;
use Clavia\Adapter\Primary\Http\Management\UserExportsHandler;
use Clavia\Adapter\Primary\Http\Management\UserHandler;
use Clavia\Adapter\Primary\Http\Management\UserIdentitiesHandler;
use Clavia\Adapter\Primary\Http\Management\UserImportsHandler;
use Clavia\Adapter\Primary\Http\Management\UserJobHandler;
use Clavia\Adapter\Primary\Http\Management\UserJobOutputHandler;
use Clavia\Adapter\Primary\Http\Management\UserMfaHandler;
use Clavia\Adapter\Primary\Http\Management\UserOrganizationsHandler;
use Clavia\Adapter\Primary\Http\Management\UserPasskeysHandler;
use Clavia\Adapter\Primary\Http\Management\UserPasswordLinkHandler;
use Clavia\Adapter\Primary\Http\Management\UserPermissionsHandler;
use Clavia\Adapter\Primary\Http\Management\UserRolesHandler;
use Clavia\Adapter\Primary\Http\Management\UserSessionsHandler;
use Clavia\Adapter\Primary\Http\Management\UsersHandler;
use Clavia\Adapter\Primary\Http\Management\WebhookDeliveriesHandler;
use Clavia\Adapter\Primary\Http\Management\WebhookHandler;
use Clavia\Adapter\Primary\Http\Management\WebhookSecretHandler;
use Clavia\Adapter\Primary\Http\Management\WebhookTestHandler;
use Clavia\Adapter\Primary\Http\Management\WebhooksHandler;
use Clavia\Adapter\Primary\Http\OAuth2\AuthorizeHandler;
use Clavia\Adapter\Primary\Http\OAuth2\ClientConfigurationHandler;
use Clavia\Adapter\Primary\Http\OAuth2\ClientRegistrationHandler;
use Clavia\Adapter\Primary\Http\OAuth2\DeviceAuthorizationHandler;
use Clavia\Adapter\Primary\Http\OAuth2\IntrospectionHandler;
use Clavia\Adapter\Primary\Http\OAuth2\OAuth2Responder;
use Clavia\Adapter\Primary\Http\OAuth2\PushedAuthorizationRequestHandler;
use Clavia\Adapter\Primary\Http\OAuth2\RevocationHandler;
use Clavia\Adapter\Primary\Http\OAuth2\TokenHandler;
use Clavia\Adapter\Primary\Http\Oidc\DiscoveryHandler;
use Clavia\Adapter\Primary\Http\Oidc\EndSessionHandler;
use Clavia\Adapter\Primary\Http\Oidc\JwksHandler;
use Clavia\Adapter\Primary\Http\Oidc\UserInfoHandler;
use Clavia\Adapter\Primary\Http\Scim\ProvisioningMiddleware;
use Clavia\Adapter\Primary\Http\Scim\ScimCatalogueHandler;
use Clavia\Adapter\Primary\Http\Scim\ScimGroupHandler;
use Clavia\Adapter\Primary\Http\Scim\ScimGroupsHandler;
use Clavia\Adapter\Primary\Http\Scim\ScimNotFoundHandler;
use Clavia\Adapter\Primary\Http\Scim\ScimNotImplementedHandler;
use Clavia\Adapter\Primary\Http\Scim\ScimResponder;
use Clavia\Adapter\Primary\Http\Scim\ScimUserHandler;
use Clavia\Adapter\Primary\Http\Scim\ScimUsersHandler;
use Clavia\Adapter\Primary\Http\Scim\ServiceProviderConfigHandler;
use Clavia\Adapter\Primary\Http\Shared\AuditContextMiddleware;
use Clavia\Adapter\Primary\Http\Shared\BearerChallenger;
use Clavia\Adapter\Primary\Http\Shared\BrandingChoice;
use Clavia\Adapter\Primary\Http\Shared\Emphasise;
use Clavia\Adapter\Primary\Http\Shared\ErrorResponder;
use Clavia\Adapter\Primary\Http\Shared\HealthHandler;
use Clavia\Adapter\Primary\Http\Shared\LanguageChoice;
use Clavia\Adapter\Primary\Http\Shared\MethodNotAllowedMiddleware;
use Clavia\Adapter\Primary\Http\Shared\MetricsHandler;
use Clavia\Adapter\Primary\Http\Shared\MetricsMiddleware;
use Clavia\Adapter\Primary\Http\Shared\NotFoundHandler;
use Clavia\Adapter\Primary\Http\Shared\PageLanguage;
use Clavia\Adapter\Primary\Http\Shared\PageRenderer;
use Clavia\Adapter\Primary\Http\Shared\TenantMiddleware;
use Clavia\Adapter\Primary\Http\Shared\TlsAskHandler;
use Clavia\Adapter\Primary\Http\Shared\Translate;
use Clavia\Adapter\Secondary\Crypto\Pbkdf2PasswordHasher;
use Clavia\Adapter\Secondary\Dns\SystemDnsTxtRecords;
use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Adapter\Secondary\IdentityProvider\IdTokenVerifier;
use Clavia\Adapter\Secondary\IdentityProvider\JwksCache;
use Clavia\Adapter\Secondary\IdentityProvider\ProviderHttp;
use Clavia\Adapter\Secondary\Messages\IcuMessages;
use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Redis\Keys;
use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Adapter\Secondary\Saml\Remote\CertificateCache;
use Clavia\Adapter\Secondary\Signing\Jose\JoseSignatureVerifier;
use Clavia\Adapter\Secondary\Signing\Remote\PublicKeyCache;
use Clavia\Adapter\Secondary\Signing\X509\SigningKeyCertificateStore;
use Clavia\Adapter\Secondary\System\AfterResponseTasks;
use Clavia\Adapter\Secondary\System\SystemClock;
use Clavia\Adapter\Secondary\System\SystemRandomSource;
use Clavia\Application\Audit\Audit;
use Clavia\Application\Audit\AuditContext;
use Clavia\Application\Audit\PurgeAuditEvents;
use Clavia\Application\Audit\ReadAuditEvents;
use Clavia\Application\Audit\Trail\AuthenticationTrail;
use Clavia\Application\Audit\Trail\AuthorizationTrail;
use Clavia\Application\Audit\Trail\ConfigurationTrail;
use Clavia\Application\Audit\Trail\DirectoryTrail;
use Clavia\Application\Authentication\Account\AccountMail;
use Clavia\Application\Authentication\Account\ConfirmEmail;
use Clavia\Application\Authentication\Account\DescribeAccountLink;
use Clavia\Application\Authentication\Account\DescribeSignUpPage;
use Clavia\Application\Authentication\Account\PasswordRemovalRule;
use Clavia\Application\Authentication\Account\PasswordScreen;
use Clavia\Application\Authentication\Account\RemovePassword;
use Clavia\Application\Authentication\Account\RequestPasswordReset;
use Clavia\Application\Authentication\Account\ResetPassword;
use Clavia\Application\Authentication\Account\SendAccountLink;
use Clavia\Application\Authentication\Account\SignUp;
use Clavia\Application\Authentication\Account\WaysIn;
use Clavia\Application\Authentication\Branding\DescribeBranding;
use Clavia\Application\Authentication\DevelopmentAutoLogin;
use Clavia\Application\Authentication\External\BeginExternalSignIn;
use Clavia\Application\Authentication\External\CompleteExternalSignIn;
use Clavia\Application\Authentication\External\ResolveExternalAccount;
use Clavia\Application\Authentication\External\Saml\BeginSamlSignIn;
use Clavia\Application\Authentication\External\Saml\CompleteSamlSignIn;
use Clavia\Application\Authentication\External\Saml\ReceiveSamlResponse;
use Clavia\Application\Authentication\HeldRequests;
use Clavia\Application\Authentication\LoginPage\DescribeLoginPage;
use Clavia\Application\Authentication\LoginThrottle;
use Clavia\Application\Authentication\Mfa\AskForStrongerSignIn;
use Clavia\Application\Authentication\Mfa\BeginEnrolmentOnTheWay;
use Clavia\Application\Authentication\Mfa\BeginPasskeySecondFactor;
use Clavia\Application\Authentication\Mfa\BeginStepUp;
use Clavia\Application\Authentication\Mfa\BeginTotpEnrollment;
use Clavia\Application\Authentication\Mfa\CompletePasskeySecondFactor;
use Clavia\Application\Authentication\Mfa\CompleteSecondFactor;
use Clavia\Application\Authentication\Mfa\ConfirmTotpEnrollment;
use Clavia\Application\Authentication\Mfa\DescribeEnrolmentOnTheWay;
use Clavia\Application\Authentication\Mfa\DescribeMfa;
use Clavia\Application\Authentication\Mfa\DescribeSecondFactorPage;
use Clavia\Application\Authentication\Mfa\DisableMfa;
use Clavia\Application\Authentication\Mfa\EnrolmentNotice;
use Clavia\Application\Authentication\Mfa\FinishEnrolmentOnTheWay;
use Clavia\Application\Authentication\Mfa\ReplaceLostPasskey;
use Clavia\Application\Authentication\Mfa\ResumeTotpEnrollment;
use Clavia\Application\Authentication\Mfa\SecondFactors;
use Clavia\Application\Authentication\Mfa\TotpSeeds;
use Clavia\Application\Authentication\Passkey\BeginPasskeyRegistration;
use Clavia\Application\Authentication\Passkey\CompletePasskeyRegistration;
use Clavia\Application\Authentication\Passkey\DescribePasskeys;
use Clavia\Application\Authentication\Passkey\OfferPasskey;
use Clavia\Application\Authentication\Passkey\RecentSignIn;
use Clavia\Application\Authentication\Passkey\RelyingParties;
use Clavia\Application\Authentication\Passkey\RemovePasskey;
use Clavia\Application\Authentication\Passkey\RenamePasskey;
use Clavia\Application\Authentication\Passkey\UsePasskey;
use Clavia\Application\Authentication\Passwordless\AnswerPasswordlessCode;
use Clavia\Application\Authentication\Passwordless\DescribePasswordlessChallenge;
use Clavia\Application\Authentication\Passwordless\FinishPasswordlessSignIn;
use Clavia\Application\Authentication\Passwordless\FollowPasswordlessLink;
use Clavia\Application\Authentication\Passwordless\SignInMail;
use Clavia\Application\Authentication\Passwordless\StartPasswordlessSignIn;
use Clavia\Application\Authentication\RequireSignIn;
use Clavia\Application\Authentication\ResolveEndUser;
use Clavia\Application\Authentication\Sessions;
use Clavia\Application\Authentication\SignIn\BeginPasskeySignIn;
use Clavia\Application\Authentication\SignIn\CompleteFirstFactor;
use Clavia\Application\Authentication\SignIn\SignInWithPasskey;
use Clavia\Application\Authentication\SignIn\SignInWithPassword;
use Clavia\Application\Authentication\SignOut;
use Clavia\Application\Authentication\SignOutEverywhere;
use Clavia\Application\Authorization\Caller\AuthenticateAuthorizationCaller;
use Clavia\Application\Authorization\Evaluation\EvaluateAccess;
use Clavia\Application\Authorization\Evaluation\SubjectFacts;
use Clavia\Application\Authorization\Feed\IdentityFeed;
use Clavia\Application\Authorization\Feed\ResyncStore;
use Clavia\Application\Authorization\Feed\StoreReconciler;
use Clavia\Application\Authorization\Feed\SyncIdentityFeed;
use Clavia\Application\Authorization\Relationships\ReadRelationships;
use Clavia\Application\Authorization\Relationships\WriteRelationships;
use Clavia\Application\Authorization\Search\SearchAccess;
use Clavia\Application\Authorization\SpokenForApi;
use Clavia\Application\Clients\RegisterMachineClient;
use Clavia\Application\Clients\Registration\DeleteClientConfiguration;
use Clavia\Application\Clients\Registration\MarkRegistrationUsed;
use Clavia\Application\Clients\Registration\PurgeUnusedRegistrations;
use Clavia\Application\Clients\Registration\ReadClientConfiguration;
use Clavia\Application\Clients\Registration\RegisterClientDynamically;
use Clavia\Application\Clients\Registration\RegisteredClients;
use Clavia\Application\Clients\Registration\RegistrationMetadata;
use Clavia\Application\Clients\Registration\UpdateClientConfiguration;
use Clavia\Application\Clients\VettedClients;
use Clavia\Application\Connection\ConnectionAccess;
use Clavia\Application\Connection\Saml\DescribeSamlServiceProvider;
use Clavia\Application\Connection\Saml\GenerateServiceProviderKeys;
use Clavia\Application\Connection\Saml\ListServiceProviderKeys;
use Clavia\Application\Connection\Saml\RotateServiceProviderKeys;
use Clavia\Application\Connection\Saml\SamlServiceProviderEndpoints;
use Clavia\Application\Development\BuildAuthorizationUrl;
use Clavia\Application\Development\SeedDashboardClient;
use Clavia\Application\Development\SeedDevelopmentData;
use Clavia\Application\Development\SeedDevelopmentTenant;
use Clavia\Application\Development\SeedManagementAccess;
use Clavia\Application\Event\EventSubscriber;
use Clavia\Application\Management\Branding\ReadBranding;
use Clavia\Application\Management\Branding\RemoveBrandingLogo;
use Clavia\Application\Management\Branding\RemoveCustomCss;
use Clavia\Application\Management\Branding\RemoveOrganizationBrandingLogo;
use Clavia\Application\Management\Branding\SetBrandingLogo;
use Clavia\Application\Management\Branding\SetCustomCss;
use Clavia\Application\Management\Branding\SetOrganizationBrandingLogo;
use Clavia\Application\Management\Branding\UpdateBranding;
use Clavia\Application\Management\Branding\UpdateOrganizationBranding;
use Clavia\Application\Management\Caller\AuthenticateManagementCaller;
use Clavia\Application\Management\ClientGrants\ReadClientGrants;
use Clavia\Application\Management\ClientGrants\RemoveClientGrant;
use Clavia\Application\Management\ClientGrants\SetClientGrant;
use Clavia\Application\Management\ClientRegistration\ReadRegistrationPolicy;
use Clavia\Application\Management\Clients\BackChannelLogoutRegistration;
use Clavia\Application\Management\Clients\ClientConnections;
use Clavia\Application\Management\Clients\DeleteClient;
use Clavia\Application\Management\Clients\KeySetUrlRegistration;
use Clavia\Application\Management\Clients\ReadClientLogo;
use Clavia\Application\Management\Clients\ReadClients;
use Clavia\Application\Management\Clients\RegisterClient;
use Clavia\Application\Management\Clients\RemoveClientLogo;
use Clavia\Application\Management\Clients\RotateClientSecret;
use Clavia\Application\Management\Clients\SetClientLogo;
use Clavia\Application\Management\Clients\UpdateClient;
use Clavia\Application\Management\Connections\CreateConnection;
use Clavia\Application\Management\Connections\DeleteConnection;
use Clavia\Application\Management\Connections\OidcConfiguration;
use Clavia\Application\Management\Connections\ReadConnections;
use Clavia\Application\Management\Connections\ReadPasswordScreening;
use Clavia\Application\Management\Connections\RefreshSamlMetadata;
use Clavia\Application\Management\Connections\SamlConfiguration;
use Clavia\Application\Management\Connections\UpdateConnection;
use Clavia\Application\Management\InitialAccessTokens\IssueInitialAccessToken;
use Clavia\Application\Management\InitialAccessTokens\ReadInitialAccessTokens;
use Clavia\Application\Management\InitialAccessTokens\RevokeInitialAccessToken;
use Clavia\Application\Management\MfaPolicies;
use Clavia\Application\Management\Organizations\CreateOrganization;
use Clavia\Application\Management\Organizations\DeleteOrganization;
use Clavia\Application\Management\Organizations\OrganizationMembers;
use Clavia\Application\Management\Organizations\OrganizationRoles;
use Clavia\Application\Management\Organizations\ReadOrganizations;
use Clavia\Application\Management\Organizations\UpdateOrganization;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\ChooseUserAccess;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Management\Provisioning\RegisterAuthorizationApi;
use Clavia\Application\Management\Provisioning\RegisterManagementApi;
use Clavia\Application\Management\Provisioning\SystemApiRegistration;
use Clavia\Application\Management\ProvisioningTokens\IssueProvisioningToken;
use Clavia\Application\Management\ProvisioningTokens\ReadProvisioningTokens;
use Clavia\Application\Management\ProvisioningTokens\RevokeProvisioningToken;
use Clavia\Application\Management\ResourceServers\AuthorizedApi;
use Clavia\Application\Management\ResourceServers\ConfigureAuthorization;
use Clavia\Application\Management\ResourceServers\DeleteResourceServer;
use Clavia\Application\Management\ResourceServers\DisableAuthorization;
use Clavia\Application\Management\ResourceServers\ReadApiRelationships;
use Clavia\Application\Management\ResourceServers\ReadModelVersions;
use Clavia\Application\Management\ResourceServers\ReadResourceServers;
use Clavia\Application\Management\ResourceServers\RegisterResourceServer;
use Clavia\Application\Management\ResourceServers\TryDecision;
use Clavia\Application\Management\ResourceServers\UpdateResourceServer;
use Clavia\Application\Management\ResourceServers\WithdrawUngrantedTokens;
use Clavia\Application\Management\Roles\CreateRole;
use Clavia\Application\Management\Roles\DeleteRole;
use Clavia\Application\Management\Roles\ReadEffectivePermissions;
use Clavia\Application\Management\Roles\ReadRoleHolders;
use Clavia\Application\Management\Roles\ReadRoles;
use Clavia\Application\Management\Roles\RoleAssignments;
use Clavia\Application\Management\Roles\RolePermissions;
use Clavia\Application\Management\Roles\UpdateRole;
use Clavia\Application\Management\Users\CreateUser;
use Clavia\Application\Management\Users\DeleteUser;
use Clavia\Application\Management\Users\Export\ExportUsers;
use Clavia\Application\Management\Users\Import\ImportLine;
use Clavia\Application\Management\Users\Import\UserImport;
use Clavia\Application\Management\Users\Jobs\QueueUserExport;
use Clavia\Application\Management\Users\Jobs\QueueUserImport;
use Clavia\Application\Management\Users\Jobs\ReadUserJobs;
use Clavia\Application\Management\Users\Jobs\RunUserJobs;
use Clavia\Application\Management\Users\ReadConsents;
use Clavia\Application\Management\Users\ReadIdentities;
use Clavia\Application\Management\Users\ReadUserPasskeys;
use Clavia\Application\Management\Users\ReadUsers;
use Clavia\Application\Management\Users\RemoveUserPasskey;
use Clavia\Application\Management\Users\ResetUserMfa;
use Clavia\Application\Management\Users\SendPasswordLink;
use Clavia\Application\Management\Users\UnlinkIdentity;
use Clavia\Application\Management\Users\UpdateUser;
use Clavia\Application\Management\Users\UserSessions;
use Clavia\Application\Management\Users\WithdrawConsent;
use Clavia\Application\Management\Webhooks\DeleteWebhook;
use Clavia\Application\Management\Webhooks\ReadWebhookDeliveries;
use Clavia\Application\Management\Webhooks\ReadWebhooks;
use Clavia\Application\Management\Webhooks\RegisterWebhook;
use Clavia\Application\Management\Webhooks\RotateWebhookSecret;
use Clavia\Application\Management\Webhooks\TestWebhook;
use Clavia\Application\Management\Webhooks\UpdateWebhook;
use Clavia\Application\Management\Webhooks\WebhookSecrets;
use Clavia\Application\Metrics\MetricsSubscriber;
use Clavia\Application\Metrics\ReadMetrics;
use Clavia\Application\OAuth2\Authorize\AuthorizationRequestRules;
use Clavia\Application\OAuth2\Authorize\Authorize;
use Clavia\Application\OAuth2\ClientAuthentication\ClientAuthenticator;
use Clavia\Application\OAuth2\ClientAuthentication\ClientFailureThrottle;
use Clavia\Application\OAuth2\ClientAuthentication\ReadClientAssertion;
use Clavia\Application\OAuth2\Consent\DecideConsent;
use Clavia\Application\OAuth2\Consent\DescribeConsent;
use Clavia\Application\OAuth2\Consent\HeldConsents;
use Clavia\Application\OAuth2\DelegatedAccess;
use Clavia\Application\OAuth2\Device\DecideDeviceRequest;
use Clavia\Application\OAuth2\Device\DescribeDeviceRequest;
use Clavia\Application\OAuth2\Device\PendingDeviceRequests;
use Clavia\Application\OAuth2\Device\RequestDeviceAuthorization;
use Clavia\Application\OAuth2\Device\UserCodeThrottle;
use Clavia\Application\OAuth2\Dpop\ReadDpopProof;
use Clavia\Application\OAuth2\Organization\OrganizationChoices;
use Clavia\Application\OAuth2\Par\PushAuthorizationRequest;
use Clavia\Application\OAuth2\ProtectedResource\CheckSenderConstraint;
use Clavia\Application\OAuth2\ReadRequestedAccess;
use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\OAuth2\Token\AccessTokenMinter;
use Clavia\Application\OAuth2\Token\ApiClaims;
use Clavia\Application\OAuth2\Token\AuthorizationCodeGrant;
use Clavia\Application\OAuth2\Token\ClientCredentialsGrant;
use Clavia\Application\OAuth2\Token\DeviceCodeGrant;
use Clavia\Application\OAuth2\Token\IssueToken;
use Clavia\Application\OAuth2\Token\RefreshTokenGrant;
use Clavia\Application\OAuth2\Token\UserScope;
use Clavia\Application\OAuth2\TokenManagement\IntrospectToken;
use Clavia\Application\OAuth2\TokenManagement\IssuedTokens;
use Clavia\Application\OAuth2\TokenManagement\RevokeToken;
use Clavia\Application\Oidc\ApplicationClaims;
use Clavia\Application\Oidc\CompactJws;
use Clavia\Application\Oidc\Discovery\ProviderMetadata;
use Clavia\Application\Oidc\IdTokenIssuer;
use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Oidc\Keys\ListEncryptionKeys;
use Clavia\Application\Oidc\Keys\ListSigningKeys;
use Clavia\Application\Oidc\Keys\PrepareNextEncryptionKey;
use Clavia\Application\Oidc\Keys\PrepareNextSigningKey;
use Clavia\Application\Oidc\Keys\PreviewSigningKeyRevocation;
use Clavia\Application\Oidc\Keys\PublishEncryptionKeys;
use Clavia\Application\Oidc\Keys\PublishSigningKeys;
use Clavia\Application\Oidc\Keys\RevokeSigningKey;
use Clavia\Application\Oidc\Keys\RotateAndRevokeSigningKey;
use Clavia\Application\Oidc\Keys\RotateEncryptionKey;
use Clavia\Application\Oidc\Keys\RotateSigningKey;
use Clavia\Application\Oidc\Logout\BackChannelLogout;
use Clavia\Application\Oidc\Logout\EndSession;
use Clavia\Application\Oidc\UserInfo\ReadUserInfo;
use Clavia\Application\Port\AccountLinkStore;
use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\BackChannelLogoutDelivery;
use Clavia\Application\Port\BreachedPasswords;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Application\Port\ConsentStateStore;
use Clavia\Application\Port\DecisionEngine;
use Clavia\Application\Port\DeferredTasks;
use Clavia\Application\Port\DeviceAuthorizationStore;
use Clavia\Application\Port\DnsTxtRecords;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\ExternalSignInStore;
use Clavia\Application\Port\IdentityProviders;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Application\Port\MailOutbox;
use Clavia\Application\Port\Mailer;
use Clavia\Application\Port\Messages;
use Clavia\Application\Port\Metrics;
use Clavia\Application\Port\MfaChallengeStore;
use Clavia\Application\Port\NonceRegistry;
use Clavia\Application\Port\OidcDiscovery;
use Clavia\Application\Port\OutboundUrls;
use Clavia\Application\Port\PasskeyVerifier;
use Clavia\Application\Port\PasswordHasher;
use Clavia\Application\Port\PasswordlessChallengeStore;
use Clavia\Application\Port\PushedAuthorizationRequestStore;
use Clavia\Application\Port\Saml\SamlAssertionReplayCache;
use Clavia\Application\Port\Saml\SamlMetadataSource;
use Clavia\Application\Port\Saml\SamlResponseStore;
use Clavia\Application\Port\Saml\SamlServiceProvider;
use Clavia\Application\Port\Saml\ServiceProviderKeyStore;
use Clavia\Application\Port\Saml\ServiceProviderKeys;
use Clavia\Application\Port\SchemaMigrator;
use Clavia\Application\Port\SecretCipher;
use Clavia\Application\Port\SessionStore;
use Clavia\Application\Port\SignatureVerifier;
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Port\StoreHold;
use Clavia\Application\Port\StylesheetParser;
use Clavia\Application\Port\TenantRotation;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Port\WebAuthnChallengeStore;
use Clavia\Application\Port\WebhookSender;
use Clavia\Application\Provisioning\AuthenticateProvisioningToken;
use Clavia\Application\Provisioning\Groups\CreateScimGroup;
use Clavia\Application\Provisioning\Groups\DeleteScimGroup;
use Clavia\Application\Provisioning\Groups\GroupMembers;
use Clavia\Application\Provisioning\Groups\GroupRoles;
use Clavia\Application\Provisioning\Groups\PatchScimGroup;
use Clavia\Application\Provisioning\Groups\ReadScimGroups;
use Clavia\Application\Provisioning\Groups\ReplaceScimGroup;
use Clavia\Application\Provisioning\Users\CreateScimUser;
use Clavia\Application\Provisioning\Users\DeleteScimUser;
use Clavia\Application\Provisioning\Users\PatchScimUser;
use Clavia\Application\Provisioning\Users\ReadScimUsers;
use Clavia\Application\Provisioning\Users\ReplaceScimUser;
use Clavia\Application\Secrets\GenerateEncryptionKey;
use Clavia\Application\Tenancy\CreateTenant;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\CustomDomains\AddCustomDomain;
use Clavia\Application\Tenancy\CustomDomains\CheckCustomDomains;
use Clavia\Application\Tenancy\CustomDomains\CustomDomainSettings;
use Clavia\Application\Tenancy\CustomDomains\DeleteCustomDomain;
use Clavia\Application\Tenancy\CustomDomains\ReadCustomDomains;
use Clavia\Application\Tenancy\CustomDomains\VerifyCustomDomain;
use Clavia\Application\Tenancy\DeleteTenant;
use Clavia\Application\Tenancy\EveryTenant;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Application\Tenancy\RegisterDashboardClients;
use Clavia\Application\Tenancy\RenameTenant;
use Clavia\Application\Tenancy\ResolveTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Application\Tenancy\TenantSetUp;
use Clavia\Application\Webhooks\DeliverWebhooks;
use Clavia\Configuration\Settings;
use Clavia\Domain\Audit\AuditLog;
use Clavia\Domain\Authentication\Mfa\MfaFactorRepository;
use Clavia\Domain\Authentication\Mfa\RecoveryCodeRepository;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Authorization\IdentityFeedOutbox;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Client\ClientLogoRepository;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\Registration\ClientRegistrationRepository;
use Clavia\Domain\Client\Registration\InitialAccessTokenRepository;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Consent\ConsentRepository;
use Clavia\Domain\Identity\ExternalIdentityRepository;
use Clavia\Domain\Identity\Jobs\UserJobRepository;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\OAuth2\AuthorizationCodeRepository;
use Clavia\Domain\OAuth2\RefreshTokenRepository;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Provisioning\ProvisionedAccountRepository;
use Clavia\Domain\Provisioning\ProvisioningTokenRepository;
use Clavia\Domain\Provisioning\ScimGroupRepository;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Languages;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Shared\SecretGenerator;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Webhook\WebhookDeliveryRepository;
use Clavia\Domain\Webhook\WebhookEndpointRepository;
use Laminas\Diactoros\RequestFactory;
use Laminas\Diactoros\ResponseFactory;
use Laminas\Diactoros\ServerRequestFilter\FilterServerRequestInterface;
use Laminas\Diactoros\StreamFactory;
use Mezzio\Middleware\ErrorResponseGenerator as MezzioErrorResponseGenerator;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Application as ConsoleApplication;

/**
 * The composition root: the only place that knows which adapter implements which port.
 *
 * Everything under `src/` receives its collaborators through its constructor; the
 * factories in {@see Container} are the only code that reads the container. A service
 * is added here, never looked up from inside a ring.
 */
final class ConfigProvider
{
    private const string TEMPLATES = __DIR__ . '/../../templates';

    /**
     * Console commands, by the name they are run with. Loaded lazily: `clavia config`
     * does not construct the collaborators of every other command.
     */
    public const array CONSOLE_COMMANDS = [
        'config' => ShowConfigCommand::class,
        'db:migrate' => MigrateDatabaseCommand::class,
        'db:status' => DatabaseStatusCommand::class,
        'tenants:create' => CreateTenantCommand::class,
        'tenants:list' => ListTenantsCommand::class,
        'tenants:delete' => DeleteTenantCommand::class,
        'dashboard:register' => RegisterDashboardClientsCommand::class,
        'secrets:generate-key' => GenerateEncryptionKeyCommand::class,
        'seed-dev' => SeedDevelopmentDataCommand::class,
        'authorize-url' => AuthorizeUrlCommand::class,
        'keys:generate' => GenerateSigningKeyCommand::class,
        'keys:rotate' => RotateSigningKeyCommand::class,
        'keys:revoke' => RevokeSigningKeyCommand::class,
        'saml-keys:generate' => GenerateServiceProviderKeysCommand::class,
        'saml-keys:rotate' => RotateServiceProviderKeysCommand::class,
        'saml-keys:list' => ListServiceProviderKeysCommand::class,
        'keys:list' => ListSigningKeysCommand::class,
        'encryption-keys:generate' => GenerateEncryptionKeysCommand::class,
        'encryption-keys:rotate' => RotateEncryptionKeyCommand::class,
        'encryption-keys:list' => ListEncryptionKeysCommand::class,
        'clients:create-m2m' => CreateMachineClientCommand::class,
        'clients:grant' => GrantClientAccessCommand::class,
        'apis:user-access' => ChooseUserAccessCommand::class,
        'clients:registration-token' => IssueRegistrationTokenCommand::class,
        'management-api:register' => RegisterManagementApiCommand::class,
        'management-api:scopes' => ListManagementScopesCommand::class,
        'roles:create' => CreateRoleCommand::class,
        'roles:assign' => AssignRoleCommand::class,
        'roles:list' => ListRolesCommand::class,
        'mail:outbox' => MailOutboxCommand::class,
        'audit:purge' => PurgeAuditEventsCommand::class,
        'domains:check' => CheckCustomDomainsCommand::class,
        'clients:purge-unused' => PurgeUnusedClientsCommand::class,
        'jobs:run' => RunJobsCommand::class,
        'webhooks:deliver' => DeliverWebhooksCommand::class,
        'fga:sync' => SyncIdentityFeedCommand::class,
        'fga:resync' => ResyncStoreCommand::class,
        'users:import-sqs' => ImportUsersFromSqsCommand::class,
    ];

    /**
     * Who acts on domain events, in the order they are told: the audit trail first, so an
     * event is on record before anything else happens because of it.
     *
     * @var list<class-string<EventSubscriber>>
     */
    public const array EVENT_SUBSCRIBERS = [
        AuthenticationTrail::class,
        AuthorizationTrail::class,
        ConfigurationTrail::class,
        DirectoryTrail::class,
        BackChannelLogout::class,
        MarkRegistrationUsed::class,
        IdentityFeed::class,
        MetricsSubscriber::class,
    ];

    /**
     * @return array{
     *     dependencies: array<string, array<string, string>>,
     *     view_helpers: array<string, array<string, string>>,
     *     templates: array{extension: string, paths: array<string, list<string>>},
     * }
     */
    public function __invoke(): array
    {
        return [
            'dependencies' => [
                'invokables' => [
                    ResponseFactoryInterface::class => ResponseFactory::class,
                    StreamFactoryInterface::class => StreamFactory::class,
                    RequestFactoryInterface::class => RequestFactory::class,
                    SignatureVerifier::class => JoseSignatureVerifier::class,

                    // One per request: where it came from and who is acting, for the audit trail.
                    AuditContext::class => AuditContext::class,
                    // One per request: the language of the page being rendered, for its templates' t().
                    PageLanguage::class => PageLanguage::class,

                    // Ports whose adapter needs nothing to be built
                    Clock::class => SystemClock::class,
                    RandomSource::class => SystemRandomSource::class,
                    PasswordHasher::class => Pbkdf2PasswordHasher::class,
                    DnsTxtRecords::class => SystemDnsTxtRecords::class,

                    // Console commands with no collaborator
                    ListManagementScopesCommand::class => ListManagementScopesCommand::class,
                ],
                'factories' => [
                    // Configuration and cross-cutting services
                    Settings::class => Container\SettingsFactory::class,
                    LoggerInterface::class => Container\LoggerFactory::class,
                    FilterServerRequestInterface::class => Container\ForwardedHeadersFilterFactory::class,

                    // Domain services and values
                    SecretGenerator::class => Container\SecretGeneratorFactory::class,
                    SigningAlgorithm::class => Container\SigningAlgorithmFactory::class,

                    // Use cases
                    GenerateEncryptionKey::class => Container\GenerateEncryptionKeyFactory::class,
                    DevelopmentAutoLogin::class => Container\DevelopmentAutoLoginFactory::class,
                    SeedDashboardClient::class => Container\SeedDashboardClientFactory::class,
                    ClientAuthenticator::class => Container\ClientAuthenticatorFactory::class,
                    ClientFailureThrottle::class => Container\ClientFailureThrottleFactory::class,
                    Authorize::class => Container\AuthorizeFactory::class,
                    AuthorizationRequestRules::class => Container\AuthorizationRequestRulesFactory::class,
                    ReadDpopProof::class => Container\ReadDpopProofFactory::class,
                    ReadRequestObject::class => Container\ReadRequestObjectFactory::class,
                    ClientKeySets::class => Container\ClientKeySetsFactory::class,
                    CheckSenderConstraint::class => Container\CheckSenderConstraintFactory::class,
                    PushAuthorizationRequest::class => Container\PushAuthorizationRequestFactory::class,
                    SigningKeysHandler::class => Container\SigningKeysHandlerFactory::class,
                    SigningKeyRevocationHandler::class => Container\SigningKeyRevocationHandlerFactory::class,
                    EncryptionKeysHandler::class => Container\EncryptionKeysHandlerFactory::class,
                    PrepareNextEncryptionKeyHandler::class => Container\PrepareNextEncryptionKeyHandlerFactory::class,
                    PrepareNextSigningKeyHandler::class => Container\PrepareNextSigningKeyHandlerFactory::class,
                    RevokeSigningKeyHandler::class => Container\RevokeSigningKeyHandlerFactory::class,
                    SamlKeysHandler::class => Container\SamlKeysHandlerFactory::class,
                    SamlMetadataHandler::class => Container\SamlMetadataHandlerFactory::class,
                    SamlSignInHandler::class => Container\SamlSignInHandlerFactory::class,
                    SamlAcsHandler::class => Container\SamlAcsHandlerFactory::class,
                    SamlCompleteHandler::class => Container\SamlCompleteHandlerFactory::class,
                    BeginSamlSignIn::class => Container\BeginSamlSignInFactory::class,
                    ReceiveSamlResponse::class => Container\ReceiveSamlResponseFactory::class,
                    CompleteSamlSignIn::class => Container\CompleteSamlSignInFactory::class,
                    SamlResponseStore::class => Container\SamlResponseStoreFactory::class,
                    SamlAssertionReplayCache::class => Container\SamlAssertionReplayCacheFactory::class,
                    ConnectionMetadataRefreshHandler::class => Container\ConnectionMetadataRefreshHandlerFactory::class,
                    InitialAccessTokensHandler::class => Container\InitialAccessTokensHandlerFactory::class,
                    WebhooksHandler::class => Container\WebhooksHandlerFactory::class,
                    WebhookHandler::class => Container\WebhookHandlerFactory::class,
                    WebhookSecretHandler::class => Container\WebhookSecretHandlerFactory::class,
                    WebhookTestHandler::class => Container\WebhookTestHandlerFactory::class,
                    WebhookDeliveriesHandler::class => Container\WebhookDeliveriesHandlerFactory::class,
                    TestWebhook::class => Container\TestWebhookFactory::class,
                    ReadWebhookDeliveries::class => Container\ReadWebhookDeliveriesFactory::class,
                    InitialAccessTokenHandler::class => Container\InitialAccessTokenHandlerFactory::class,
                    RegistrationPolicyHandler::class => Container\RegistrationPolicyHandlerFactory::class,
                    PasswordScreeningHandler::class => Container\PasswordScreeningHandlerFactory::class,
                    ProvisioningTokensHandler::class => Container\ProvisioningTokensHandlerFactory::class,
                    ProvisioningTokenHandler::class => Container\ProvisioningTokenHandlerFactory::class,
                    TenantsHandler::class => Container\TenantsHandlerFactory::class,
                    CreateTenantCommand::class => Container\CreateTenantCommandFactory::class,
                    ListTenantsCommand::class => Container\ListTenantsCommandFactory::class,
                    DeleteTenantCommand::class => Container\DeleteTenantCommandFactory::class,
                    TenantHandler::class => Container\TenantHandlerFactory::class,
                    TenantSetUp::class => Container\TenantSetUpFactory::class,
                    RegisterDashboardClient::class => Container\RegisterDashboardClientFactory::class,
                    RegisterDashboardClients::class => Container\RegisterDashboardClientsFactory::class,
                    RegisterDashboardClientsCommand::class => Container\RegisterDashboardClientsCommandFactory::class,
                    SeedDevelopmentTenant::class => Container\SeedDevelopmentTenantFactory::class,
                    CreateTenant::class => Container\CreateTenantFactory::class,
                    ReadTenants::class => Container\ReadTenantsFactory::class,
                    RenameTenant::class => Container\RenameTenantFactory::class,
                    DeleteTenant::class => Container\DeleteTenantFactory::class,
                    ProvisioningMiddleware::class => Container\ProvisioningMiddlewareFactory::class,
                    ScimResponder::class => Container\ScimResponderFactory::class,
                    ServiceProviderConfigHandler::class => Container\ServiceProviderConfigHandlerFactory::class,
                    ScimCatalogueHandler::class => Container\ScimCatalogueHandlerFactory::class,
                    ScimNotImplementedHandler::class => Container\ScimNotImplementedHandlerFactory::class,
                    ScimNotFoundHandler::class => Container\ScimNotFoundHandlerFactory::class,
                    ScimUsersHandler::class => Container\ScimUsersHandlerFactory::class,
                    ScimUserHandler::class => Container\ScimUserHandlerFactory::class,
                    ScimGroupsHandler::class => Container\ScimGroupsHandlerFactory::class,
                    ScimGroupHandler::class => Container\ScimGroupHandlerFactory::class,
                    ClientRegistrationHandler::class => Container\ClientRegistrationHandlerFactory::class,
                    UserImportsHandler::class => Container\UserImportsHandlerFactory::class,
                    UserJobHandler::class => Container\UserJobHandlerFactory::class,
                    UserExportsHandler::class => Container\UserExportsHandlerFactory::class,
                    UserJobOutputHandler::class => Container\UserJobOutputHandlerFactory::class,
                    ClientConfigurationHandler::class => Container\ClientConfigurationHandlerFactory::class,
                    PushedAuthorizationRequestHandler::class
                        => Container\PushedAuthorizationRequestHandlerFactory::class,
                    HeldConsents::class => Container\HeldConsentsFactory::class,
                    DescribeConsent::class => Container\DescribeConsentFactory::class,
                    OrganizationChoices::class => Container\OrganizationChoicesFactory::class,
                    DecideConsent::class => Container\DecideConsentFactory::class,
                    AccessTokenMinter::class => Container\AccessTokenMinterFactory::class,
                    ApiClaims::class => Container\ApiClaimsFactory::class,
                    AuthorizationCodeGrant::class => Container\AuthorizationCodeGrantFactory::class,
                    RefreshTokenGrant::class => Container\RefreshTokenGrantFactory::class,
                    UserScope::class => Container\UserScopeFactory::class,
                    ClientCredentialsGrant::class => Container\ClientCredentialsGrantFactory::class,
                    RegisterMachineClient::class => Container\RegisterMachineClientFactory::class,
                    IssueToken::class => Container\IssueTokenFactory::class,
                    DeviceCodeGrant::class => Container\DeviceCodeGrantFactory::class,
                    ReadRequestedAccess::class => Container\ReadRequestedAccessFactory::class,
                    DelegatedAccess::class => Container\DelegatedAccessFactory::class,
                    VettedClients::class => Container\VettedClientsFactory::class,
                    RequestDeviceAuthorization::class => Container\RequestDeviceAuthorizationFactory::class,
                    PendingDeviceRequests::class => Container\PendingDeviceRequestsFactory::class,
                    DescribeDeviceRequest::class => Container\DescribeDeviceRequestFactory::class,
                    DecideDeviceRequest::class => Container\DecideDeviceRequestFactory::class,
                    IssuedTokens::class => Container\IssuedTokensFactory::class,
                    IntrospectToken::class => Container\IntrospectTokenFactory::class,
                    RevokeToken::class => Container\RevokeTokenFactory::class,
                    SeedDevelopmentData::class => Container\SeedDevelopmentDataFactory::class,
                    SeedManagementAccess::class => Container\SeedManagementAccessFactory::class,
                    BuildAuthorizationUrl::class => Container\BuildAuthorizationUrlFactory::class,
                    Sessions::class => Container\SessionsFactory::class,
                    LoginThrottle::class => Container\LoginThrottleFactory::class,
                    UserCodeThrottle::class => Container\UserCodeThrottleFactory::class,
                    ResolveEndUser::class => Container\ResolveEndUserFactory::class,
                    SignInWithPassword::class => Container\SignInWithPasswordFactory::class,
                    SignOut::class => Container\SignOutFactory::class,
                    SignOutEverywhere::class => Container\SignOutEverywhereFactory::class,
                    BackChannelLogout::class => Container\BackChannelLogoutFactory::class,
                    BackChannelLogoutDelivery::class => Container\BackChannelLogoutDeliveryFactory::class,
                    AfterResponseTasks::class => Container\AfterResponseTasksFactory::class,
                    TenantScope::class => Container\TenantScopeFactory::class,
                    KeyCustody::class => Container\KeyCustodyFactory::class,
                    ResolveTenant::class => Container\ResolveTenantFactory::class,
                    InstanceAddresses::class => Container\InstanceAddressesFactory::class,
                    UserSessions::class => Container\UserSessionsFactory::class,
                    BackChannelLogoutRegistration::class => Container\BackChannelLogoutRegistrationFactory::class,
                    KeySetUrlRegistration::class => Container\KeySetUrlRegistrationFactory::class,
                    DescribeLoginPage::class => Container\DescribeLoginPageFactory::class,
                    CompactJws::class => Container\CompactJwsFactory::class,
                    IdTokenIssuer::class => Container\IdTokenIssuerFactory::class,
                    ApplicationClaims::class => Container\ApplicationClaimsFactory::class,
                    ProviderMetadata::class => Container\ProviderMetadataFactory::class,
                    PublishSigningKeys::class => Container\PublishSigningKeysFactory::class,
                    PublishEncryptionKeys::class => Container\PublishEncryptionKeysFactory::class,
                    GenerateEncryptionKeys::class => Container\GenerateEncryptionKeysFactory::class,
                    PrepareNextEncryptionKey::class => Container\PrepareNextEncryptionKeyFactory::class,
                    RotateEncryptionKey::class => Container\RotateEncryptionKeyFactory::class,
                    ListEncryptionKeys::class => Container\ListEncryptionKeysFactory::class,
                    EncryptionKeyStore::class => Container\EncryptionKeyStoreFactory::class,
                    EncryptionKeys::class => Container\EncryptionKeysFactory::class,
                    GenerateEncryptionKeysCommand::class => Container\GenerateEncryptionKeysCommandFactory::class,
                    RotateEncryptionKeyCommand::class => Container\RotateEncryptionKeyCommandFactory::class,
                    ListEncryptionKeysCommand::class => Container\ListEncryptionKeysCommandFactory::class,
                    GenerateSigningKey::class => Container\GenerateSigningKeyFactory::class,
                    RotateSigningKey::class => Container\RotateSigningKeyFactory::class,
                    PrepareNextSigningKey::class => Container\PrepareNextSigningKeyFactory::class,
                    RotateAndRevokeSigningKey::class => Container\RotateAndRevokeSigningKeyFactory::class,
                    RevokeSigningKey::class => Container\RevokeSigningKeyFactory::class,
                    PreviewSigningKeyRevocation::class => Container\PreviewSigningKeyRevocationFactory::class,
                    ListSigningKeys::class => Container\ListSigningKeysFactory::class,
                    GenerateServiceProviderKeys::class => Container\GenerateServiceProviderKeysFactory::class,
                    RotateServiceProviderKeys::class => Container\RotateServiceProviderKeysFactory::class,
                    ListServiceProviderKeys::class => Container\ListServiceProviderKeysFactory::class,
                    GenerateServiceProviderKeysCommand::class
                        => Container\GenerateServiceProviderKeysCommandFactory::class,
                    RotateServiceProviderKeysCommand::class => Container\RotateServiceProviderKeysCommandFactory::class,
                    ListServiceProviderKeysCommand::class => Container\ListServiceProviderKeysCommandFactory::class,
                    ReadUserInfo::class => Container\ReadUserInfoFactory::class,
                    EndSession::class => Container\EndSessionFactory::class,
                    EndSessionHandler::class => Container\EndSessionHandlerFactory::class,
                    CompleteFirstFactor::class => Container\CompleteFirstFactorFactory::class,
                    ExternalIdentityRepository::class => Container\ExternalIdentityRepositoryFactory::class,
                    ExternalSignInStore::class => Container\ExternalSignInStoreFactory::class,
                    ProviderHttp::class => Container\ProviderHttpFactory::class,
                    BeginExternalSignIn::class => Container\BeginExternalSignInFactory::class,
                    ResolveExternalAccount::class => Container\ResolveExternalAccountFactory::class,
                    CompleteExternalSignIn::class => Container\CompleteExternalSignInFactory::class,
                    ExternalSignInHandler::class => Container\ExternalSignInHandlerFactory::class,
                    ExternalSignInCallbackHandler::class => Container\ExternalSignInCallbackHandlerFactory::class,
                    Mailer::class => Container\MailerFactory::class,
                    BreachedPasswords::class => Container\BreachedPasswordsFactory::class,
                    DecisionEngine::class => Container\DecisionEngineFactory::class,
                    Container\FgaHttpClientFactory::SERVICE => Container\FgaHttpClientFactory::class,
                    PasswordScreen::class => Container\PasswordScreenFactory::class,
                    MailOutbox::class => Container\MailOutboxFactory::class,
                    TenantRotation::class => Container\TenantRotationFactory::class,
                    EveryTenant::class => Container\EveryTenantFactory::class,
                    TenantWorker::class => Container\TenantWorkerFactory::class,
                    PasswordlessChallengeStore::class => Container\PasswordlessChallengeStoreFactory::class,
                    SignInMail::class => Container\SignInMailFactory::class,
                    DescribePasswordlessChallenge::class => Container\DescribePasswordlessChallengeFactory::class,
                    StartPasswordlessSignIn::class => Container\StartPasswordlessSignInFactory::class,
                    FinishPasswordlessSignIn::class => Container\FinishPasswordlessSignInFactory::class,
                    AnswerPasswordlessCode::class => Container\AnswerPasswordlessCodeFactory::class,
                    FollowPasswordlessLink::class => Container\FollowPasswordlessLinkFactory::class,
                    PasswordlessStartHandler::class => Container\PasswordlessStartHandlerFactory::class,
                    PasswordlessCodeHandler::class => Container\PasswordlessCodeHandlerFactory::class,
                    PasswordlessLinkHandler::class => Container\PasswordlessLinkHandlerFactory::class,
                    AccountLinkStore::class => Container\AccountLinkStoreFactory::class,
                    AccountMail::class => Container\AccountMailFactory::class,
                    SendAccountLink::class => Container\SendAccountLinkFactory::class,
                    SignUp::class => Container\SignUpFactory::class,
                    DescribeSignUpPage::class => Container\DescribeSignUpPageFactory::class,
                    ConfirmEmail::class => Container\ConfirmEmailFactory::class,
                    DescribeAccountLink::class => Container\DescribeAccountLinkFactory::class,
                    RequestPasswordReset::class => Container\RequestPasswordResetFactory::class,
                    ResetPassword::class => Container\ResetPasswordFactory::class,
                    SignUpHandler::class => Container\SignUpHandlerFactory::class,
                    VerifyEmailHandler::class => Container\VerifyEmailHandlerFactory::class,
                    PasswordForgotHandler::class => Container\PasswordForgotHandlerFactory::class,
                    PasswordResetHandler::class => Container\PasswordResetHandlerFactory::class,
                    ClientInterface::class => Container\HttpClientFactory::class,
                    IdentityProviders::class => Container\IdentityProvidersFactory::class,
                    IdTokenVerifier::class => Container\IdTokenVerifierFactory::class,
                    JwksCache::class => Container\JwksCacheFactory::class,
                    OutboundUrlPolicy::class => Container\OutboundUrlPolicyFactory::class,
                    OidcDiscovery::class => Container\OidcDiscoveryFactory::class,
                    ConnectionAccess::class => Container\ConnectionAccessFactory::class,
                    MfaFactorRepository::class => Container\MfaFactorRepositoryFactory::class,
                    PasskeyRepository::class => Container\PasskeyRepositoryFactory::class,
                    RecoveryCodeRepository::class => Container\RecoveryCodeRepositoryFactory::class,
                    MfaChallengeStore::class => Container\MfaChallengeStoreFactory::class,
                    TotpSeeds::class => Container\TotpSeedsFactory::class,
                    DescribeMfa::class => Container\DescribeMfaFactory::class,
                    BeginTotpEnrollment::class => Container\BeginTotpEnrollmentFactory::class,
                    ResumeTotpEnrollment::class => Container\ResumeTotpEnrollmentFactory::class,
                    ConfirmTotpEnrollment::class => Container\ConfirmTotpEnrollmentFactory::class,
                    DisableMfa::class => Container\DisableMfaFactory::class,
                    CompleteSecondFactor::class => Container\CompleteSecondFactorFactory::class,
                    DescribeSecondFactorPage::class => Container\DescribeSecondFactorPageFactory::class,
                    SecondFactors::class => Container\SecondFactorsFactory::class,
                    BeginStepUp::class => Container\BeginStepUpFactory::class,
                    AskForStrongerSignIn::class => Container\AskForStrongerSignInFactory::class,
                    EnrolmentNotice::class => Container\EnrolmentNoticeFactory::class,
                    ReplaceLostPasskey::class => Container\ReplaceLostPasskeyFactory::class,
                    DescribeEnrolmentOnTheWay::class => Container\DescribeEnrolmentOnTheWayFactory::class,
                    BeginEnrolmentOnTheWay::class => Container\BeginEnrolmentOnTheWayFactory::class,
                    FinishEnrolmentOnTheWay::class => Container\FinishEnrolmentOnTheWayFactory::class,
                    RequireSignIn::class => Container\RequireSignInFactory::class,
                    ResetUserMfa::class => Container\ResetUserMfaFactory::class,
                    SendPasswordLink::class => Container\SendPasswordLinkFactory::class,
                    MfaChallengeHandler::class => Container\MfaChallengeHandlerFactory::class,
                    ConsentHandler::class => Container\ConsentHandlerFactory::class,
                    OrganizationPickerHandler::class => Container\OrganizationPickerHandlerFactory::class,
                    MfaSettingsHandler::class => Container\MfaSettingsHandlerFactory::class,
                    PasskeysHandler::class => Container\PasskeysHandlerFactory::class,
                    BeginPasskeySecondFactor::class => Container\BeginPasskeySecondFactorFactory::class,
                    UsePasskey::class => Container\UsePasskeyFactory::class,
                    BeginPasskeySignIn::class => Container\BeginPasskeySignInFactory::class,
                    SignInWithPasskey::class => Container\SignInWithPasskeyFactory::class,
                    LoginForm::class => Container\LoginFormFactory::class,
                    PasskeySignInHandler::class => Container\PasskeySignInHandlerFactory::class,
                    CompletePasskeySecondFactor::class => Container\CompletePasskeySecondFactorFactory::class,
                    BeginPasskeyRegistration::class => Container\BeginPasskeyRegistrationFactory::class,
                    CompletePasskeyRegistration::class => Container\CompletePasskeyRegistrationFactory::class,
                    DescribePasskeys::class => Container\DescribePasskeysFactory::class,
                    RenamePasskey::class => Container\RenamePasskeyFactory::class,
                    RemovePasskey::class => Container\RemovePasskeyFactory::class,
                    RemovePassword::class => Container\RemovePasswordFactory::class,
                    PasswordRemovalRule::class => Container\PasswordRemovalRuleFactory::class,
                    WaysIn::class => Container\WaysInFactory::class,
                    OfferPasskey::class => Container\OfferPasskeyFactory::class,
                    RecentSignIn::class => Container\RecentSignInFactory::class,
                    RelyingParties::class => Container\RelyingPartiesFactory::class,
                    UserMfaHandler::class => Container\UserMfaHandlerFactory::class,
                    UserPasskeysHandler::class => Container\UserPasskeysHandlerFactory::class,
                    ReadUserPasskeys::class => Container\ReadUserPasskeysFactory::class,
                    RemoveUserPasskey::class => Container\RemoveUserPasskeyFactory::class,
                    UserPasswordLinkHandler::class => Container\UserPasswordLinkHandlerFactory::class,
                    ReadUsers::class => Container\ReadUsersFactory::class,
                    CreateUser::class => Container\CreateUserFactory::class,
                    UpdateUser::class => Container\UpdateUserFactory::class,
                    DeleteUser::class => Container\DeleteUserFactory::class,
                    ReadClients::class => Container\ReadClientsFactory::class,
                    MfaPolicies::class => Container\MfaPoliciesFactory::class,
                    RegisterClient::class => Container\RegisterClientFactory::class,
                    ClientConnections::class => Container\ClientConnectionsFactory::class,
                    ReadClientGrants::class => Container\ReadClientGrantsFactory::class,
                    SetClientGrant::class => Container\SetClientGrantFactory::class,
                    RemoveClientGrant::class => Container\RemoveClientGrantFactory::class,
                    ReadConnections::class => Container\ReadConnectionsFactory::class,
                    OidcConfiguration::class => Container\OidcConfigurationFactory::class,
                    CreateConnection::class => Container\CreateConnectionFactory::class,
                    UpdateConnection::class => Container\UpdateConnectionFactory::class,
                    DeleteConnection::class => Container\DeleteConnectionFactory::class,
                    UpdateClient::class => Container\UpdateClientFactory::class,
                    RotateClientSecret::class => Container\RotateClientSecretFactory::class,
                    SetClientLogo::class => Container\SetClientLogoFactory::class,
                    RemoveClientLogo::class => Container\RemoveClientLogoFactory::class,
                    ReadClientLogo::class => Container\ReadClientLogoFactory::class,
                    DescribeBranding::class => Container\DescribeBrandingFactory::class,
                    DeleteClient::class => Container\DeleteClientFactory::class,
                    ReadResourceServers::class => Container\ReadResourceServersFactory::class,
                    RegisterResourceServer::class => Container\RegisterResourceServerFactory::class,
                    UpdateResourceServer::class => Container\UpdateResourceServerFactory::class,
                    WithdrawUngrantedTokens::class => Container\WithdrawUngrantedTokensFactory::class,
                    DeleteResourceServer::class => Container\DeleteResourceServerFactory::class,
                    ConfigureAuthorization::class => Container\ConfigureAuthorizationFactory::class,
                    AuthorizedApi::class => Container\AuthorizedApiFactory::class,
                    ReadModelVersions::class => Container\ReadModelVersionsFactory::class,
                    ReadApiRelationships::class => Container\ReadApiRelationshipsFactory::class,
                    TryDecision::class => Container\TryDecisionFactory::class,
                    StoreReconciler::class => Container\StoreReconcilerFactory::class,
                    SyncIdentityFeed::class => Container\SyncIdentityFeedFactory::class,
                    ResyncStore::class => Container\ResyncStoreFactory::class,
                    IdentityFeed::class => Container\IdentityFeedFactory::class,
                    DisableAuthorization::class => Container\DisableAuthorizationFactory::class,
                    GrantClientAccess::class => Container\GrantClientAccessFactory::class,
                    ChooseUserAccess::class => Container\ChooseUserAccessFactory::class,
                    RegisterManagementApi::class => Container\RegisterManagementApiFactory::class,
                    SystemApiRegistration::class => Container\SystemApiRegistrationFactory::class,
                    RegisterAuthorizationApi::class => Container\RegisterAuthorizationApiFactory::class,
                    AuthenticateManagementCaller::class => Container\AuthenticateManagementCallerFactory::class,
                    RolePermissions::class => Container\RolePermissionsFactory::class,
                    ReadRoles::class => Container\ReadRolesFactory::class,
                    CreateRole::class => Container\CreateRoleFactory::class,
                    CreateOrganization::class => Container\CreateOrganizationFactory::class,
                    ReadOrganizations::class => Container\ReadOrganizationsFactory::class,
                    UpdateOrganization::class => Container\UpdateOrganizationFactory::class,
                    ReadBranding::class => Container\ReadBrandingFactory::class,
                    UpdateBranding::class => Container\UpdateBrandingFactory::class,
                    SetBrandingLogo::class => Container\SetBrandingLogoFactory::class,
                    RemoveBrandingLogo::class => Container\RemoveBrandingLogoFactory::class,
                    SetCustomCss::class => Container\SetCustomCssFactory::class,
                    CustomDomainSettings::class => Container\CustomDomainSettingsFactory::class,
                    AddCustomDomain::class => Container\AddCustomDomainFactory::class,
                    ReadCustomDomains::class => Container\ReadCustomDomainsFactory::class,
                    VerifyCustomDomain::class => Container\VerifyCustomDomainFactory::class,
                    DeleteCustomDomain::class => Container\DeleteCustomDomainFactory::class,
                    CheckCustomDomains::class => Container\CheckCustomDomainsFactory::class,
                    RemoveCustomCss::class => Container\RemoveCustomCssFactory::class,
                    StylesheetParser::class => Container\StylesheetParserFactory::class,
                    UpdateOrganizationBranding::class => Container\UpdateOrganizationBrandingFactory::class,
                    SetOrganizationBrandingLogo::class => Container\SetOrganizationBrandingLogoFactory::class,
                    RemoveOrganizationBrandingLogo::class => Container\RemoveOrganizationBrandingLogoFactory::class,
                    DeleteOrganization::class => Container\DeleteOrganizationFactory::class,
                    OrganizationMembers::class => Container\OrganizationMembersFactory::class,
                    OrganizationRoles::class => Container\OrganizationRolesFactory::class,
                    IssueInitialAccessToken::class => Container\IssueInitialAccessTokenFactory::class,
                    WebhookSecrets::class => Container\WebhookSecretsFactory::class,
                    RegisterWebhook::class => Container\RegisterWebhookFactory::class,
                    UpdateWebhook::class => Container\UpdateWebhookFactory::class,
                    DeleteWebhook::class => Container\DeleteWebhookFactory::class,
                    RotateWebhookSecret::class => Container\RotateWebhookSecretFactory::class,
                    ReadWebhooks::class => Container\ReadWebhooksFactory::class,
                    RevokeInitialAccessToken::class => Container\RevokeInitialAccessTokenFactory::class,
                    ReadInitialAccessTokens::class => Container\ReadInitialAccessTokensFactory::class,
                    ReadRegistrationPolicy::class => Container\ReadRegistrationPolicyFactory::class,
                    ReadPasswordScreening::class => Container\ReadPasswordScreeningFactory::class,
                    IssueProvisioningToken::class => Container\IssueProvisioningTokenFactory::class,
                    ReadProvisioningTokens::class => Container\ReadProvisioningTokensFactory::class,
                    RevokeProvisioningToken::class => Container\RevokeProvisioningTokenFactory::class,
                    AuthenticateProvisioningToken::class => Container\AuthenticateProvisioningTokenFactory::class,
                    CreateScimUser::class => Container\CreateScimUserFactory::class,
                    ReadScimUsers::class => Container\ReadScimUsersFactory::class,
                    ReplaceScimUser::class => Container\ReplaceScimUserFactory::class,
                    PatchScimUser::class => Container\PatchScimUserFactory::class,
                    DeleteScimUser::class => Container\DeleteScimUserFactory::class,
                    GroupRoles::class => Container\GroupRolesFactory::class,
                    GroupMembers::class => Container\GroupMembersFactory::class,
                    ReadScimGroups::class => Container\ReadScimGroupsFactory::class,
                    CreateScimGroup::class => Container\CreateScimGroupFactory::class,
                    ReplaceScimGroup::class => Container\ReplaceScimGroupFactory::class,
                    PatchScimGroup::class => Container\PatchScimGroupFactory::class,
                    DeleteScimGroup::class => Container\DeleteScimGroupFactory::class,
                    RegistrationMetadata::class => Container\RegistrationMetadataFactory::class,
                    RegisterClientDynamically::class => Container\RegisterClientDynamicallyFactory::class,
                    ImportLine::class => Container\ImportLineFactory::class,
                    UserImport::class => Container\ImportUserFactory::class,
                    QueueUserImport::class => Container\QueueUserImportFactory::class,
                    QueueUserExport::class => Container\QueueUserExportFactory::class,
                    ExportUsers::class => Container\ExportUsersFactory::class,
                    RunUserJobs::class => Container\RunUserJobsFactory::class,
                    ReadUserJobs::class => Container\ReadUserJobsFactory::class,
                    RegisteredClients::class => Container\RegisteredClientsFactory::class,
                    ReadClientConfiguration::class => Container\ReadClientConfigurationFactory::class,
                    UpdateClientConfiguration::class => Container\UpdateClientConfigurationFactory::class,
                    DeleteClientConfiguration::class => Container\DeleteClientConfigurationFactory::class,
                    MarkRegistrationUsed::class => Container\MarkRegistrationUsedFactory::class,
                    MetricsSubscriber::class => Container\MetricsSubscriberFactory::class,
                    ReadMetrics::class => Container\ReadMetricsFactory::class,
                    Metrics::class => Container\MetricsFactory::class,
                    PurgeUnusedRegistrations::class => Container\PurgeUnusedRegistrationsFactory::class,
                    UpdateRole::class => Container\UpdateRoleFactory::class,
                    DeleteRole::class => Container\DeleteRoleFactory::class,
                    RoleAssignments::class => Container\RoleAssignmentsFactory::class,
                    ReadRoleHolders::class => Container\ReadRoleHoldersFactory::class,
                    ReadEffectivePermissions::class => Container\ReadEffectivePermissionsFactory::class,
                    ReadConsents::class => Container\ReadConsentsFactory::class,
                    ReadIdentities::class => Container\ReadIdentitiesFactory::class,
                    UnlinkIdentity::class => Container\UnlinkIdentityFactory::class,
                    WithdrawConsent::class => Container\WithdrawConsentFactory::class,
                    EnsureRole::class => Container\EnsureRoleFactory::class,
                    AssignRole::class => Container\AssignRoleFactory::class,

                    // Secondary adapters, each registered under the port it implements
                    Database::class => Container\DatabaseFactory::class,
                    TransactionManager::class => Container\TransactionManagerFactory::class,
                    SchemaMigrator::class => Container\SchemaMigratorFactory::class,
                    RedisConnection::class => Container\RedisConnectionFactory::class,
                    Keys::class => Container\KeysFactory::class,
                    ReadClientAssertion::class => Container\ReadClientAssertionFactory::class,
                    SecretCipher::class => Container\SecretCipherFactory::class,
                    UserRepository::class => Container\UserRepositoryFactory::class,
                    ClientRepository::class => Container\ClientRepositoryFactory::class,
                    ClientLogoRepository::class => Container\ClientLogoRepositoryFactory::class,
                    TenantRepository::class => Container\TenantRepositoryFactory::class,
                    ConnectionRepository::class => Container\ConnectionRepositoryFactory::class,
                    AuthorizationCodeRepository::class => Container\AuthorizationCodeRepositoryFactory::class,
                    AccessTokenRepository::class => Container\AccessTokenRepositoryFactory::class,
                    RefreshTokenRepository::class => Container\RefreshTokenRepositoryFactory::class,
                    ResourceServerRepository::class => Container\ResourceServerRepositoryFactory::class,
                    ClientGrantRepository::class => Container\ClientGrantRepositoryFactory::class,
                    RoleRepository::class => Container\RoleRepositoryFactory::class,
                    OrganizationRepository::class => Container\OrganizationRepositoryFactory::class,
                    TenantBrandingRepository::class => Container\TenantBrandingRepositoryFactory::class,
                    OrganizationBrandingRepository::class => Container\OrganizationBrandingRepositoryFactory::class,
                    CustomDomainRepository::class => Container\CustomDomainRepositoryFactory::class,
                    TenantKeyReferenceRepository::class => Container\TenantKeyReferenceRepositoryFactory::class,
                    TenantProviderKeys::class => Container\TenantProviderKeysFactory::class,
                    KeyReferenceCheck::class => Container\KeyReferenceCheckFactory::class,
                    ProviderKeySettings::class => Container\ProviderKeySettingsFactory::class,
                    SetTenantKeys::class => Container\SetTenantKeysFactory::class,
                    ReadTenantKeys::class => Container\ReadTenantKeysFactory::class,
                    TenantKeysHandler::class => Container\TenantKeysHandlerFactory::class,
                    InitialAccessTokenRepository::class => Container\InitialAccessTokenRepositoryFactory::class,
                    ProvisioningTokenRepository::class => Container\ProvisioningTokenRepositoryFactory::class,
                    ProvisionedAccountRepository::class => Container\ProvisionedAccountRepositoryFactory::class,
                    ScimGroupRepository::class => Container\ScimGroupRepositoryFactory::class,
                    WebhookEndpointRepository::class => Container\WebhookEndpointRepositoryFactory::class,
                    WebhookDeliveryRepository::class => Container\WebhookDeliveryRepositoryFactory::class,
                    IdentityFeedOutbox::class => Container\IdentityFeedOutboxFactory::class,
                    StoreHold::class => Container\StoreHoldFactory::class,
                    ClientRegistrationRepository::class => Container\ClientRegistrationRepositoryFactory::class,
                    UserJobRepository::class => Container\UserJobRepositoryFactory::class,
                    ConsentRepository::class => Container\ConsentRepositoryFactory::class,
                    LoginStateStore::class => Container\LoginStateStoreFactory::class,
                    PushedAuthorizationRequestStore::class => Container\PushedAuthorizationRequestStoreFactory::class,
                    ConsentStateStore::class => Container\ConsentStateStoreFactory::class,
                    WebAuthnChallengeStore::class => Container\WebAuthnChallengeStoreFactory::class,
                    PasskeyVerifier::class => Container\PasskeyVerifierFactory::class,
                    DeviceAuthorizationStore::class => Container\DeviceAuthorizationStoreFactory::class,
                    SessionStore::class => Container\SessionStoreFactory::class,
                    AttemptCounter::class => Container\AttemptCounterFactory::class,
                    NonceRegistry::class => Container\NonceRegistryFactory::class,
                    TokenSigner::class => Container\TokenSignerFactory::class,
                    SigningKeyCertificates::class => Container\SigningKeyCertificatesFactory::class,
                    SigningKeyCertificateStore::class => Container\SigningKeyCertificateStoreFactory::class,
                    AuditLog::class => Container\AuditLogFactory::class,
                    Audit::class => Container\AuditFactory::class,
                    AuthenticationTrail::class => Container\AuthenticationTrailFactory::class,
                    AuthorizationTrail::class => Container\AuthorizationTrailFactory::class,
                    ConfigurationTrail::class => Container\ConfigurationTrailFactory::class,
                    DirectoryTrail::class => Container\DirectoryTrailFactory::class,
                    DomainEvents::class => Container\DomainEventsFactory::class,
                    ReadAuditEvents::class => Container\ReadAuditEventsFactory::class,
                    PurgeAuditEvents::class => Container\PurgeAuditEventsFactory::class,
                    AuditContextMiddleware::class => Container\AuditContextMiddlewareFactory::class,
                    TenantMiddleware::class => Container\TenantMiddlewareFactory::class,
                    AuditEventsHandler::class => Container\AuditEventsHandlerFactory::class,
                    PurgeAuditEventsCommand::class => Container\PurgeAuditEventsCommandFactory::class,
                    CheckCustomDomainsCommand::class => Container\CheckCustomDomainsCommandFactory::class,
                    PublicKeyCache::class => Container\PublicKeyCacheFactory::class,
                    Container\SigningHttpClientFactory::SERVICE => Container\SigningHttpClientFactory::class,
                    SigningKeyStore::class => Container\SigningKeyStoreFactory::class,
                    ServiceProviderKeyStore::class => Container\ServiceProviderKeyStoreFactory::class,
                    ServiceProviderKeys::class => Container\ServiceProviderKeysFactory::class,
                    SamlServiceProvider::class => Container\SamlServiceProviderFactory::class,
                    SamlMetadataSource::class => Container\SamlMetadataSourceFactory::class,
                    SamlServiceProviderEndpoints::class => Container\SamlServiceProviderEndpointsFactory::class,
                    SamlConfiguration::class => Container\SamlConfigurationFactory::class,
                    RefreshSamlMetadata::class => Container\RefreshSamlMetadataFactory::class,
                    DescribeSamlServiceProvider::class => Container\DescribeSamlServiceProviderFactory::class,
                    CertificateCache::class => Container\SamlCertificateCacheFactory::class,

                    // Primary adapter: HTTP
                    HealthHandler::class => Container\HealthHandlerFactory::class,
                    LanguageChoice::class => Container\LanguageChoiceFactory::class,
                    HeldRequests::class => Container\HeldRequestsFactory::class,
                    Languages::class => Container\LanguagesFactory::class,
                    IcuMessages::class => Container\IcuMessagesFactory::class,
                    MetricsHandler::class => Container\MetricsHandlerFactory::class,
                    TlsAskHandler::class => Container\TlsAskHandlerFactory::class,
                    MetricsMiddleware::class => Container\MetricsMiddlewareFactory::class,
                    NotFoundHandler::class => Container\NotFoundHandlerFactory::class,
                    MethodNotAllowedMiddleware::class => Container\MethodNotAllowedMiddlewareFactory::class,
                    MezzioErrorResponseGenerator::class => Container\ErrorResponseGeneratorFactory::class,
                    PageRenderer::class => Container\PageRendererFactory::class,
                    ErrorResponder::class => Container\ErrorResponderFactory::class,
                    OAuth2Responder::class => Container\OAuth2ResponderFactory::class,
                    AuthorizeHandler::class => Container\AuthorizeHandlerFactory::class,
                    TokenHandler::class => Container\TokenHandlerFactory::class,
                    DeviceAuthorizationHandler::class => Container\DeviceAuthorizationHandlerFactory::class,
                    DeviceHandler::class => Container\DeviceHandlerFactory::class,
                    IntrospectionHandler::class => Container\IntrospectionHandlerFactory::class,
                    RevocationHandler::class => Container\RevocationHandlerFactory::class,
                    AuthCookies::class => Container\AuthCookiesFactory::class,
                    AuthPageResponder::class => Container\AuthPageResponderFactory::class,
                    LoginPageHandler::class => Container\LoginPageHandlerFactory::class,
                    LoginHandler::class => Container\LoginHandlerFactory::class,
                    LogoutHandler::class => Container\LogoutHandlerFactory::class,
                    SameOriginForm::class => Container\SameOriginFormFactory::class,
                    ThemeHandler::class => Container\ThemeHandlerFactory::class,
                    LanguageHandler::class => Container\LanguageHandlerFactory::class,
                    BearerChallenger::class => Container\BearerChallengerFactory::class,
                    DiscoveryHandler::class => Container\DiscoveryHandlerFactory::class,
                    JwksHandler::class => Container\JwksHandlerFactory::class,
                    UserInfoHandler::class => Container\UserInfoHandlerFactory::class,
                    ManagementContract::class => Container\ManagementContractFactory::class,
                    ManagementResponder::class => Container\ManagementResponderFactory::class,
                    ManagementApiMiddleware::class => Container\ManagementApiMiddlewareFactory::class,
                    AccessContract::class => Container\AccessContractFactory::class,
                    AccessApiMiddleware::class => Container\AccessApiMiddlewareFactory::class,
                    RelationshipsHandler::class => Container\RelationshipsHandlerFactory::class,
                    AuthenticateAuthorizationCaller::class => Container\AuthenticateAuthorizationCallerFactory::class,
                    SpokenForApi::class => Container\SpokenForApiFactory::class,
                    WriteRelationships::class => Container\WriteRelationshipsFactory::class,
                    ReadRelationships::class => Container\ReadRelationshipsFactory::class,
                    EvaluationHandler::class => Container\EvaluationHandlerFactory::class,
                    AuthZenMetadataHandler::class => Container\AuthZenMetadataHandlerFactory::class,
                    EvaluateAccess::class => Container\EvaluateAccessFactory::class,
                    SearchAccess::class => Container\SearchAccessFactory::class,
                    SearchHandler::class => Container\SearchHandlerFactory::class,
                    SubjectFacts::class => Container\SubjectFactsFactory::class,
                    UsersHandler::class => Container\UsersHandlerFactory::class,
                    UserHandler::class => Container\UserHandlerFactory::class,
                    ClientsHandler::class => Container\ClientsHandlerFactory::class,
                    ClientHandler::class => Container\ClientHandlerFactory::class,
                    ClientLogoHandler::class => Container\ClientLogoHandlerFactory::class,
                    BrandingHandler::class => Container\BrandingHandlerFactory::class,
                    BrandingChoice::class => Container\BrandingChoiceFactory::class,
                    RotateClientSecretHandler::class => Container\RotateClientSecretHandlerFactory::class,
                    ResourceServersHandler::class => Container\ResourceServersHandlerFactory::class,
                    ResourceServerHandler::class => Container\ResourceServerHandlerFactory::class,
                    ResourceServerAuthorizationHandler::class
                        => Container\ResourceServerAuthorizationHandlerFactory::class,
                    AuthorizationModelsHandler::class => Container\AuthorizationModelsHandlerFactory::class,
                    AuthorizationRelationshipsHandler::class
                        => Container\AuthorizationRelationshipsHandlerFactory::class,
                    AuthorizationEvaluationHandler::class => Container\AuthorizationEvaluationHandlerFactory::class,
                    RolesHandler::class => Container\RolesHandlerFactory::class,
                    RoleHandler::class => Container\RoleHandlerFactory::class,
                    RoleUsersHandler::class => Container\RoleUsersHandlerFactory::class,
                    OrganizationsHandler::class => Container\OrganizationsHandlerFactory::class,
                    OrganizationHandler::class => Container\OrganizationHandlerFactory::class,
                    TenantBrandingHandler::class => Container\TenantBrandingHandlerFactory::class,
                    TenantBrandingLogoHandler::class => Container\TenantBrandingLogoHandlerFactory::class,
                    TenantBrandingCssHandler::class => Container\TenantBrandingCssHandlerFactory::class,
                    CustomDomainView::class => Container\CustomDomainViewFactory::class,
                    CustomDomainsHandler::class => Container\CustomDomainsHandlerFactory::class,
                    CustomDomainHandler::class => Container\CustomDomainHandlerFactory::class,
                    OrganizationBrandingHandler::class => Container\OrganizationBrandingHandlerFactory::class,
                    OrganizationBrandingLogoHandler::class => Container\OrganizationBrandingLogoHandlerFactory::class,
                    OrganizationMembersHandler::class => Container\OrganizationMembersHandlerFactory::class,
                    OrganizationMemberRolesHandler::class => Container\OrganizationMemberRolesHandlerFactory::class,
                    UserOrganizationsHandler::class => Container\UserOrganizationsHandlerFactory::class,
                    UserRolesHandler::class => Container\UserRolesHandlerFactory::class,
                    UserPermissionsHandler::class => Container\UserPermissionsHandlerFactory::class,
                    UserConsentsHandler::class => Container\UserConsentsHandlerFactory::class,
                    UserSessionsHandler::class => Container\UserSessionsHandlerFactory::class,
                    UserIdentitiesHandler::class => Container\UserIdentitiesHandlerFactory::class,
                    ConnectionsHandler::class => Container\ConnectionsHandlerFactory::class,
                    ConnectionHandler::class => Container\ConnectionHandlerFactory::class,
                    ClientConnectionsHandler::class => Container\ClientConnectionsHandlerFactory::class,
                    ClientGrantsHandler::class => Container\ClientGrantsHandlerFactory::class,
                    ClientGrantHandler::class => Container\ClientGrantHandlerFactory::class,

                    // Primary adapter: CLI
                    ConsoleApplication::class => Container\ConsoleApplicationFactory::class,
                    ShowConfigCommand::class => Container\ShowConfigCommandFactory::class,
                    MigrateDatabaseCommand::class => Container\MigrateDatabaseCommandFactory::class,
                    DatabaseStatusCommand::class => Container\DatabaseStatusCommandFactory::class,
                    GenerateEncryptionKeyCommand::class => Container\GenerateEncryptionKeyCommandFactory::class,
                    SeedDevelopmentDataCommand::class => Container\SeedDevelopmentDataCommandFactory::class,
                    AuthorizeUrlCommand::class => Container\AuthorizeUrlCommandFactory::class,
                    GenerateSigningKeyCommand::class => Container\GenerateSigningKeyCommandFactory::class,
                    RotateSigningKeyCommand::class => Container\RotateSigningKeyCommandFactory::class,
                    RevokeSigningKeyCommand::class => Container\RevokeSigningKeyCommandFactory::class,
                    ListSigningKeysCommand::class => Container\ListSigningKeysCommandFactory::class,
                    CreateMachineClientCommand::class => Container\CreateMachineClientCommandFactory::class,
                    IssueRegistrationTokenCommand::class => Container\IssueRegistrationTokenCommandFactory::class,
                    PurgeUnusedClientsCommand::class => Container\PurgeUnusedClientsCommandFactory::class,
                    RunJobsCommand::class => Container\RunJobsCommandFactory::class,
                    DeliverWebhooksCommand::class => Container\DeliverWebhooksCommandFactory::class,
                    SyncIdentityFeedCommand::class => Container\SyncIdentityFeedCommandFactory::class,
                    ResyncStoreCommand::class => Container\ResyncStoreCommandFactory::class,
                    DeliverWebhooks::class => Container\DeliverWebhooksFactory::class,
                    WebhookSender::class => Container\WebhookSenderFactory::class,
                    ImportUsersFromSqsCommand::class => Container\ImportUsersFromSqsCommandFactory::class,
                    QueueMessagesFactory::class => Container\SqsQueueMessagesFactoryFactory::class,
                    GrantClientAccessCommand::class => Container\GrantClientAccessCommandFactory::class,
                    ChooseUserAccessCommand::class => Container\ChooseUserAccessCommandFactory::class,
                    RegisterManagementApiCommand::class => Container\RegisterManagementApiCommandFactory::class,
                    CreateRoleCommand::class => Container\CreateRoleCommandFactory::class,
                    AssignRoleCommand::class => Container\AssignRoleCommandFactory::class,
                    ListRolesCommand::class => Container\ListRolesCommandFactory::class,
                    MailOutboxCommand::class => Container\MailOutboxCommandFactory::class,
                ],
                // A port whose adapter is also asked for by its own name: one instance.
                'aliases' => [
                    // The entry point runs the tasks; the application only defers them.
                    DeferredTasks::class => AfterResponseTasks::class,
                    OutboundUrls::class => OutboundUrlPolicy::class,
                    Messages::class => IcuMessages::class,
                    // The addresses are the scope's: read when needed, never kept from construction.
                    CurrentHosts::class => TenantScope::class,
                ],
            ],
            // The server-rendered pages: `layout::page`, `auth::login`, `error::page`,
            // `partial::field`…
            // laminas-view's PhpRenderer, through Mezzio's TemplateRendererInterface.
            // The templates' helpers beside laminas-view's own: t() words a message, emphasised() one with
            // a value in bold (docs/design/translated-sign-in-pages.md).
            'view_helpers' => [
                'aliases' => ['t' => Translate::class, 'emphasised' => Emphasise::class],
                'factories' => [
                    Translate::class => Container\TranslateFactory::class,
                    Emphasise::class => Container\EmphasiseFactory::class,
                ],
            ],
            'templates' => [
                'extension' => 'phtml',
                'paths' => [
                    'layout' => [self::TEMPLATES . '/layout'],
                    'auth' => [self::TEMPLATES . '/auth'],
                    'error' => [self::TEMPLATES . '/error'],
                    'partial' => [self::TEMPLATES . '/partial'],
                ],
            ],
        ];
    }
}
