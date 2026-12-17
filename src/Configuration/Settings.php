<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Configuration;

/**
 * Runtime configuration for the Clavia authorization server.
 *
 * **Every constructor parameter is an environment variable.** A parameter named
 * `rootDomain` is set with `CLAVIA_ROOT_DOMAIN` ({@see self::variableName()}), and the
 * default written here is only the value used when nothing supplies one. There is no
 * separate list to keep in step — adding a parameter adds a setting, and
 * `clavia config` prints the whole surface from this class.
 *
 * Instances are built by {@see self::fromEnvironment()}, which coerces, bounds-checks
 * and cross-checks every value. Precedence is decided by the caller that assembles the
 * variables: the process environment, then `.env`, then the default.
 *
 * This class belongs to no ring of the hexagon: it is plain configuration, readable by
 * the adapters and the composition root, and never by the domain or the application
 * layer, which receive the few values they need as arguments.
 */
final readonly class Settings
{
    public const string VARIABLE_PREFIX = 'CLAVIA_';

    /**
     * Subdomain labels Clavia itself occupies on any deployment's domain. Reserved so
     * that nothing provisioned later (a tenant slug, a per-client host) can shadow the
     * origin where credentials are typed or the one where the backoffice lives. `api`
     * is deliberately absent: the Management API is a path under `management.*`, not a
     * host — see "Domain configuration" in CLAUDE.md.
     */
    public const array RESERVED_SUBDOMAIN_LABELS = ['auth', 'management', 'www'];

    /**
     * @internal Use {@see self::fromEnvironment()}: this constructor checks nothing.
     *
     * @param list<non-empty-string> $trustedProxies
     * @param list<string> $signingRetiredKeyRefs
     * @param list<string> $encryptionRetiredKeyRefs
     * @param list<string> $samlRetiredEncryptionKeyRefs
     * @param list<string> $scopesSupported
     * @param list<non-empty-string> $languages
     */
    public function __construct(
        /**
         * The deployment's domain — `acme.com`, `clavia.io`, whatever DNS the operator
         * controls. Every host Clavia needs is derived from it: `auth.{rootDomain}` is
         * the OAuth2/OIDC/login origin and `management.{rootDomain}` the backoffice.
         * Required, with no default, because there is no domain that is right for
         * everyone and a wrong one silently issues tokens with a wrong `iss`.
         */
        public string $rootDomain,
        public Environment $env = Environment::Development,
        /**
         * The `iss` claim, and the base of every URL in the discovery document.
         * Derived as `https://auth.{rootDomain}` when unset. Relying parties pin this
         * and reject tokens whose `iss` does not match exactly, so overriding it — or
         * changing the domain — invalidates every token already issued.
         */
        public string $issuerUrl = '',
        /**
         * Reverse proxies whose `X-Forwarded-Proto` is believed: addresses or CIDR
         * ranges, or `*` for any. Empty by default, which is right when the web server
         * speaks FastCGI to PHP directly (it reports the scheme itself). Set it when a
         * load balancer terminates TLS in front of that web server; get it wrong and
         * every URL the server builds has the wrong scheme.
         */
        public array $trustedProxies = [],
        // ------------------------------------------------------------------
        // Token signing
        // ------------------------------------------------------------------
        /**
         * `postgres`, `aws-kms`, `gcp-kms`, `azure-key-vault`, or the class name of a
         * custom backend. The three cloud options are non-extractable; `postgres`
         * holds the key itself (encrypted with `secretEncryptionKey`) and is the
         * default only because it needs no external service.
         */
        public string $signingBackend = 'postgres',
        /**
         * Provider-specific key identifier. Required by every backend except
         * `postgres`, which keeps its keys in the database. It names one immutable key
         * version — an AWS key ARN or id, a GCP `cryptoKeyVersions/…` resource, a
         * versioned Key Vault key URL — never an alias that could be repointed.
         */
        public ?string $signingKeyRef = null,
        /**
         * Keys of the same remote backend that sign nothing any more but stay in the JWKS
         * until every token they signed has expired: the rotation path for a provider
         * that does not rotate an asymmetric key itself. Refused with `postgres`, which
         * retires its own keys.
         */
        public array $signingRetiredKeyRefs = [],
        /**
         * The next key of the same remote backend (docs/design/signing-key-rotation.md): published, with
         * its certificate, and never signing a token, so relying parties that pin keys can add it before
         * the operator promotes it by making it `CLAVIA_SIGNING_KEY_REF`. A key version, never an alias,
         * as the active key. Refused with `postgres`, which keeps its next key in its table.
         */
        public ?string $signingNextKeyRef = null,
        /**
         * How long a retired encryption key still decrypts the request objects clients encrypted to it
         * (docs/design/encrypted-request-objects.md §3): past any client's cached JWKS (an hour), and past a request
         * held behind a sign-in (a day at most). Days.
         */
        #[Range(min: 1, max: 90)]
        public int $encryptionKeyGraceDays = 7,
        /**
         * With a KMS signing backend, the key clients encrypt request objects to
         * (docs/design/encrypted-request-objects.md §3): an RSA key of the same provider made to decrypt with
         * RSA-OAEP over SHA-256, never leaving it. One key version, never an alias, as for signing. Unset, a KMS
         * deployment publishes no encryption key. Refused with `postgres`, which makes its own
         * (`clavia encryption-keys:generate`).
         */
        public ?string $encryptionKeyRef = null,
        /**
         * The next encryption key of the same provider: published beside the active one, so a client may encrypt
         * to it before the operator promotes it by making it `CLAVIA_ENCRYPTION_KEY_REF`. Needs an active key.
         */
        public ?string $encryptionNextKeyRef = null,
        /**
         * Encryption keys of the same provider that are published no more and still decrypt, for a request a
         * client encrypted to a JWKS it had cached: listed for the grace the operator chooses (a week, as
         * `CLAVIA_ENCRYPTION_KEY_GRACE_DAYS` keeps the postgres backend's), then removed.
         */
        public array $encryptionRetiredKeyRefs = [],
        /** JWS algorithm for issued tokens. RS256 is mandatory-to-implement for OIDC. */
        public string $signingAlgorithm = 'RS256',
        /** Region for the AWS KMS backend. Falls through to the AWS resolution chain when unset. */
        public ?string $awsRegion = null,
        /** Aims the AWS KMS backend at a local emulator. Refused outside development. */
        public ?string $awsKmsEndpointUrl = null,
        /**
         * The Microsoft Entra tenant for the Azure Key Vault backend. With
         * `azureClientId`, and a secret or a federated token file, the backend signs in
         * as that application; without them it uses the managed identity of the host.
         */
        public ?string $azureTenantId = null,
        /** The application to sign in as, or the user-assigned managed identity to use. */
        public ?string $azureClientId = null,
        public ?string $azureClientSecret = null,
        /** The token AKS workload identity projects into the pod, presented instead of a secret. */
        public ?string $azureFederatedTokenFile = null,
        /**
         * Base64 32-byte key encrypting secrets that must be readable back. Without
         * it the postgres backend refuses to create or use a key: there is no fallback
         * to storing it in the clear.
         */
        public ?string $secretEncryptionKey = null,
        /** Lifetime of an ID token, seconds. It is an authentication receipt, not an API credential. */
        #[Range(min: 1)]
        public int $idTokenLifetime = 300,
        /** Lifetime of a back-channel logout token (OIDC Back-Channel Logout 1.0 §2.4), seconds. */
        #[Range(min: 1, max: 600)]
        public int $backchannelLogoutTokenLifetime = 120,
        /**
         * Let outbound requests reach loopback, private and link-local addresses. That
         * check is an SSRF guard; refused outside development.
         */
        public bool $outboundAllowPrivateAddresses = false,
        // ------------------------------------------------------------------
        // PostgreSQL — the same CLAVIA_POSTGRES_* values docker-compose.yml uses
        // ------------------------------------------------------------------
        public string $postgresHost = 'localhost',
        #[Range(min: 1, max: 65535)]
        public int $postgresPort = 5433,
        /**
         * The role that owns the tables: it runs the migrations (`db:migrate`, `db:status`) and nothing
         * else. Row-level security does not bind a table's owner, so the application never connects as it.
         */
        public string $postgresUser = 'clavia',
        public string $postgresPassword = 'clavia',
        public string $postgresDb = 'clavia',
        /**
         * The role the application connects as (docs/design/multi-tenancy.md §3): neither superuser, nor
         * `BYPASSRLS`, nor the tables' owner, so every row-level security policy binds it. `db:migrate`
         * grants it what it needs; creating it is the operator's (docs/PRODUCTION.md).
         */
        public string $postgresAppUser = 'clavia_app',
        /** Its password: `clavia_app` in development, required anywhere else (or CLAVIA_DATABASE_URL). */
        public string $postgresAppPassword = '',
        /**
         * `postgresql://user:password@host:port/database`, as the application role. Assembled from
         * CLAVIA_POSTGRES_APP_USER, CLAVIA_POSTGRES_APP_PASSWORD and the parts above when unset.
         */
        public string $databaseUrl = '',
        /**
         * The same, as the owner, for the migrations alone. Assembled from CLAVIA_POSTGRES_USER,
         * CLAVIA_POSTGRES_PASSWORD and the parts above when unset.
         */
        public string $databaseMigrationUrl = '',
        // ------------------------------------------------------------------
        // Redis — short-TTL material only: losing it signs everyone out and corrupts nothing
        // ------------------------------------------------------------------
        public string $redisHost = 'localhost',
        #[Range(min: 1, max: 65535)]
        public int $redisPort = 6379,
        #[Range(min: 0)]
        public int $redisDb = 0,
        /** `redis://host:port/db`. Assembled from the parts above when unset. */
        public string $redisUrl = '',
        // ------------------------------------------------------------------
        // Browser sessions
        // ------------------------------------------------------------------
        /** Name of the session cookie. Host-only: no `Domain` attribute is ever set. */
        public string $sessionCookieName = 'clavia_session',
        /** Sliding window: a session expires this long after its last use. Seconds. */
        #[Range(min: 1)]
        public int $sessionIdleLifetime = 28800,
        /** Hard ceiling regardless of activity. Seconds. */
        #[Range(min: 1)]
        public int $sessionAbsoluteLifetime = 604800,
        /** `Secure` flag on the session and CSRF cookies. Refused as false outside development. */
        public bool $sessionCookieSecure = true,
        /** Failed password attempts, per account and per client address, before the login endpoint refuses. */
        #[Range(min: 1)]
        public int $loginMaxAttempts = 10,
        #[Range(min: 1)]
        public int $loginAttemptWindow = 900,
        /**
         * Failed requests at the token, introspection, revocation and device authorization
         * endpoints, per client address and per client that proved itself with a secret, before
         * those endpoints answer `429`. Only failures count: a wrong secret, a rejected grant.
         */
        #[Range(min: 1)]
        public int $tokenMaxFailures = 20,
        /** How long such a failure counts, seconds; every new one restarts it. */
        #[Range(min: 1)]
        public int $tokenFailureWindow = 300,
        /**
         * How long a `request_uri` from `/oauth2/par` is good for, seconds (RFC 9126 §2.2: short,
         * since it only has to last until the browser reaches the authorization endpoint). A
         * request held for the sign-in page is pushed again for as long as the login state.
         */
        #[Range(min: 5, max: 600)]
        public int $parLifetime = 60,
        /**
         * How old a DPoP proof's `iat` may be, seconds, and how long its `jti` is remembered against
         * replay (RFC 9449 §11.1): a proof is made for one request and sent at once.
         */
        #[Range(min: 5, max: 300)]
        public int $dpopProofLifetime = 60,
        /**
         * How long a DPoP nonce this server provides is current, seconds (RFC 9449 §8); the
         * previous one is accepted as long again. Each client needs one extra round trip per window.
         */
        #[Range(min: 30, max: 3600)]
        public int $dpopNonceLifetime = 300,
        /**
         * The longest a client assertion (`private_key_jwt`, RFC 7523 §3) may live, seconds: `exp` at most this far
         * from now and from its `iat`. Its `jti` is remembered as long, against replay.
         */
        #[Range(min: 30, max: 600)]
        public int $clientAssertionLifetime = 300,
        /**
         * Who may register a client at `/oauth2/register` (RFC 7591; docs/design/
         * dynamic-client-registration.md): nobody (`off`, the default), a bearer of an initial
         * access token an operator issued (`token`), or anybody (`open`, docs/design/
         * open-client-registration.md). An openly registered client is held apart: nobody vouches for
         * it, so it reaches only the APIs that accept it, and people are told so before they consent.
         */
        public ClientRegistration $clientRegistration = ClientRegistration::Off,
        /**
         * Registrations one client address may ask for at `/oauth2/register` per window, valid or
         * not: an initial access token is checked by digest, and a flood of guesses is still bounded.
         */
        #[Range(min: 1, max: 1000)]
        public int $clientRegistrationMaxPerAddress = 20,
        /** The window those registrations are counted in, seconds; every one restarts it. */
        #[Range(min: 60, max: 86400)]
        public int $clientRegistrationWindow = 3600,
        /**
         * How long a self-registered client never issued a token is kept, days, before
         * `clavia clients:purge-unused` deletes it: an initial access token handed out in bulk leaves
         * clients nobody finished setting up. A client used once is kept for good.
         */
        #[Range(min: 1, max: 365)]
        public int $clientRegistrationUnusedLifetime = 30,
        /**
         * How long a client that registered itself with no initial access token, and was never issued a
         * token, is kept, days (docs/design/open-client-registration.md §3). Nobody vouched for it, and
         * software registers and signs in within a minute: a day is generous.
         */
        #[Range(min: 1, max: 30)]
        public int $clientRegistrationOpenUnusedLifetime = 1,
        /**
         * Open registrations one client address (an IPv6 /64) may make per window, counted when a client
         * is made: a developer fixing a refused request is not counted against.
         */
        #[Range(min: 1, max: 1000)]
        public int $clientRegistrationOpenMaxPerAddress = 10,
        /** The window those open registrations are counted in, seconds. */
        #[Range(min: 3600, max: 604800)]
        public int $clientRegistrationOpenWindow = 86400,
        /**
         * Unvetted clients never used that may exist at once: past it, open registration answers `503`
         * while everything already made, and every sign-in, keeps working. A quota per address is
         * defeated by many addresses; this bounds the rows anyone can make.
         */
        #[Range(min: 100, max: 1000000)]
        public int $clientRegistrationOpenMaxUnused = 10000,
        /**
         * How long such a client not issued a token is kept, days: software registering per installation
         * leaves one behind each time. Never shorter than a refresh token's idle lifetime and a day, so
         * the purge never deletes a client still holding a live refresh token.
         */
        #[Range(min: 1, max: 3650)]
        public int $clientRegistrationOpenIdleLifetime = 45,
        /**
         * Where the dashboard publishes its public keys (docs/design/multi-tenancy-organisations.md §2, #510):
         * every tenant's `clavia-dashboard` client authenticates by them (`private_key_jwt`), never by a secret per
         * tenant. Unset, no tenant gets a dashboard client and `dashboard:register` refuses. Held to the outbound
         * policy, as any client's `jwks_uri` is.
         */
        public ?string $dashboardJwksUri = null,
        /**
         * Whether a tenant may serve its sign-in pages on a domain of its own, proven by a DNS `TXT` record
         * (docs/design/multi-tenancy-organisations.md §2, *Custom domains*, #518). The edge must be ready for
         * hosts outside the root domain: Caddy reads the same variable, `true` or `false`, and serves such a host
         * only when it is on. Off, no domain is added, and none resolves to a tenant.
         */
        public bool $customDomains = false,
        /**
         * The host a custom domain's `CNAME` points at, shown to operators with the record to publish: the
         * edge's own name. Required when custom domains are on.
         */
        public ?string $customDomainTarget = null,
        /** How long the audit trail keeps an event, days; `clavia audit:purge` removes what is older. */
        #[Range(min: 1)]
        public int $auditRetentionDays = 90,
        // ------------------------------------------------------------------
        // Metrics (Prometheus, served on the internal listener only)
        // ------------------------------------------------------------------
        /**
         * Measure tokens, sign-ins, refusals, mail and request latency, kept in Redis and exposed at
         * `/metrics` on the internal listener (a request Caddy marks `CLAVIA_LISTENER=internal`; never
         * on auth.* or management.*). On by default: a request's samples cost one Redis round trip,
         * after its response is out. Off, nothing is recorded and `/metrics` is `404`.
         */
        public bool $metricsEnabled = true,
        // ------------------------------------------------------------------
        // Languages (docs/design/translated-sign-in-pages.md)
        // ------------------------------------------------------------------
        /**
         * The languages the sign-in pages and mail are offered in: BCP 47 tags (`en`, `fr`, `pt-BR`),
         * space- or comma-separated, each with a catalogue in `translations/`. Every shipped catalogue by
         * default; fewer to offer fewer.
         */
        public array $languages = ['en', 'fr'],
        /** The language when nothing a person, an application or a browser asks for is offered. */
        public string $defaultLanguage = 'en',
        // ------------------------------------------------------------------
        // Multi-factor authentication
        // ------------------------------------------------------------------
        /** Seconds the browser has to finish the second step after its password was accepted. */
        #[Range(min: 1)]
        public int $mfaChallengeLifetime = 300,
        /** Wrong codes allowed on one challenge before it is destroyed. */
        #[Range(min: 1)]
        public int $mfaMaxAttempts = 5,
        /** Single-use recovery codes issued when a factor is confirmed. */
        #[Range(min: 1, max: 20)]
        public int $mfaRecoveryCodeCount = 10,
        // ------------------------------------------------------------------
        // Social login — a provider appears once both halves are set
        // ------------------------------------------------------------------
        public ?string $googleClientId = null,
        public ?string $googleClientSecret = null,
        public ?string $githubClientId = null,
        public ?string $githubClientSecret = null,
        /**
         * Whether a first social sign-in may attach itself to an existing local account
         * with the same address. Only ever with an address the provider reports as verified.
         */
        public bool $socialAutoLink = true,
        // ------------------------------------------------------------------
        // Email — passwordless sign-in
        // ------------------------------------------------------------------
        public EmailBackend $emailBackend = EmailBackend::Console,
        /** The `From` address. Derived from the domain when unset. */
        public ?string $emailFrom = null,
        public ?string $smtpHost = null,
        #[Range(min: 1)]
        public int $smtpPort = 587,
        public ?string $smtpUsername = null,
        public ?string $smtpPassword = null,
        public bool $smtpStarttls = true,
        /** How long a one-time code stays valid, seconds. */
        #[Range(min: 1, max: 1800)]
        public int $passwordlessCodeLifetime = 600,
        /** How long a sign-in link stays valid, seconds. */
        #[Range(min: 1, max: 3600)]
        public int $passwordlessLinkLifetime = 900,
        #[Range(min: 1, max: 10)]
        public int $passwordlessMaxAttempts = 5,
        /** Sign-in emails one address (and one client address) may trigger per hour. */
        #[Range(min: 1)]
        public int $passwordlessSendLimit = 5,
        /**
         * How long an email verification link stays valid, seconds: a day by default, since a
         * person signing up may read their mail later.
         */
        #[Range(min: 600, max: 604800)]
        public int $verificationLinkLifetime = 86400,
        /** How long a password reset link stays valid, seconds. */
        #[Range(min: 300, max: 86400)]
        public int $resetLinkLifetime = 1800,
        /**
         * Account emails — verification and reset links, the notice that an address is taken —
         * one address (and one client address) may trigger per hour.
         */
        #[Range(min: 1, max: 100)]
        public int $accountEmailSendLimit = 5,
        /** Accounts one client address may create from the sign-up page per hour. */
        #[Range(min: 1, max: 1000)]
        public int $signUpLimit = 10,
        /**
         * Refuse a new password found in Have I Been Pwned's Pwned Passwords (NIST SP 800-63B
         * §5.1.1.2), at sign-up, at a reset and through the Management API. Only the first five
         * characters of the password's SHA-1 leave the server (k-anonymity). Off by default
         * because it calls a third party; when on and the service is down, the password is let
         * through and a warning logged.
         */
        public bool $breachedPasswordCheck = false,
        // ------------------------------------------------------------------
        // Fine-grained authorization (docs/design/fine-grained-authorization.md §3)
        // ------------------------------------------------------------------
        /**
         * Where OpenFGA, the decision engine, is: an http or https URL with no credentials, query or
         * fragment. Unset, fine-grained authorization is off. Infrastructure, like the database's
         * URL, on the private network beside Clavia: it is not held to the outbound policy, which
         * would refuse its private address.
         */
        public ?string $fgaUrl = null,
        /**
         * The preshared key OpenFGA is started with (`OPENFGA_AUTHN_PRESHARED_KEYS`), 16 to 512
         * characters. Only Clavia holds it, so no API can reach the engine around Clavia. Required
         * with the URL.
         */
        public ?string $fgaApiKey = null,
        /** How long one call to OpenFGA may take, seconds; past it, no decision is made. */
        #[Range(min: 1, max: 10)]
        public int $fgaTimeout = 2,
        // ------------------------------------------------------------------
        // Passkeys (docs/design/passkeys.md)
        // ------------------------------------------------------------------
        /** Turns every passkey page and flow on or off. */
        public bool $passkeysEnabled = true,
        /**
         * The WebAuthn relying party id: the domain every passkey is bound to. Derived as the
         * sign-in host; it may be a parent of it within CLAVIA_ROOT_DOMAIN, and nothing else, or
         * no browser would accept it. Changing it orphans every passkey already registered, so it
         * is decided once, per deployment.
         */
        public string $webauthnRpId = '',
        /** The name authenticators show beside a passkey. Derived as CLAVIA_ROOT_DOMAIN. */
        public string $webauthnRpName = '',
        /** How long a WebAuthn ceremony may take, seconds: from the options sent to the response. */
        #[Range(min: 60, max: 600)]
        public int $webauthnCeremonyLifetime = 300,
        /** Passkeys one account may hold. */
        #[Range(min: 1, max: 50)]
        public int $passkeyMaxPerUser = 10,
        /**
         * Seconds since sign-in within which a person may add or remove a passkey. Later, they sign
         * in again first: a browser left signed in should not be enough to change how the account
         * is protected.
         */
        #[Range(min: 60, max: 86400)]
        public int $passkeyReauthWindow = 600,
        /**
         * Whether signing in with a passkey whose authenticator verified the person (a biometric or
         * a PIN) is multi-factor by itself: possession and inherence or knowledge. On, a second
         * factor after it would be redundant; off, it follows as after a password.
         */
        public bool $passkeySatisfiesMfa = true,
        /**
         * Days before an account that was offered a passkey after signing in is offered one again
         * (docs/design/passkey-policies.md §5.4). Asking at every sign-in teaches people to dismiss
         * it. Which connections offer is theirs to say (`offer_passkeys`).
         */
        #[Range(min: 1, max: 365)]
        public int $passkeyOfferIntervalDays = 30,
        // ------------------------------------------------------------------
        // OAuth2
        // ------------------------------------------------------------------
        /** Authorization codes are single-use and short-lived; OAuth 2.1 recommends one minute at most. */
        #[Range(min: 1, max: 600)]
        public int $authorizationCodeLifetime = 60,
        #[Range(min: 1)]
        public int $accessTokenLifetime = 3600,
        /** Idle limit of a refresh token: every refresh issues a new one with a fresh lifetime. Seconds. */
        #[Range(min: 1)]
        public int $refreshTokenLifetime = 2592000,
        /** The longest a chain of refresh tokens descended from one sign-in may live. Seconds. */
        #[Range(min: 1)]
        public int $refreshTokenAbsoluteLifetime = 7776000,
        /** How long a device has to get its user code typed in (RFC 8628 `expires_in`). Seconds. */
        #[Range(min: 1, max: 1800)]
        public int $deviceCodeLifetime = 600,
        /** Minimum seconds between two polls with one device code (RFC 8628 `interval`). */
        #[Range(min: 1)]
        public int $devicePollInterval = 5,
        /**
         * Scopes this server is willing to issue in an interactive flow: the OIDC scopes, and `offline_access`
         * (OIDC Core §11), which clients such as mobile and server-side applications send as a matter of course
         * and which a person is asked about like any other scope.
         */
        public array $scopesSupported = ['openid', 'profile', 'email', 'offline_access'],
        /**
         * Audience of the Management API. Derived from the domain when unset
         * (`https://management.{rootDomain}/api/v1/`). An identifier, never dereferenced.
         */
        public ?string $managementApiIdentifier = null,
        /**
         * Development-only bypass of the login page: `/oauth2/authorize` resolves the end
         * user to this address whenever no session cookie is presented. Refused outside
         * development.
         */
        public ?string $devAutologinEmail = null,
        /**
         * Where the SAML service provider's signing and encryption keys live
         * (docs/design/saml-connections.md §3). `postgres` keeps them sealed with
         * `secretEncryptionKey`; `aws-kms`, `gcp-kms` and `azure-key-vault` keep them in a KMS, named
         * by the references below.
         */
        public SamlKeyBackend $samlKeyBackend = SamlKeyBackend::Postgres,
        /**
         * With a remote SAML key backend: the key version that signs requests and the service
         * provider's certificates (asymmetric sign, RSA 3072 or 4096). Named as a token key is,
         * never by an alias.
         */
        public ?string $samlSigningKeyRef = null,
        /** With a remote SAML key backend: the key version assertions are encrypted to (RSA-OAEP). */
        public ?string $samlEncryptionKeyRef = null,
        /** The signing key published ahead of a rotation, with its encryption key: both or neither. */
        public ?string $samlNextSigningKeyRef = null,
        /** The encryption key published ahead of a rotation. */
        public ?string $samlNextEncryptionKeyRef = null,
        /**
         * Encryption keys no longer published that still decrypt, until identity providers have
         * moved to the current one.
         */
        public array $samlRetiredEncryptionKeyRefs = [],
        /**
         * How long a next pair of SAML service provider keys is published beside the current one
         * before `saml-keys:rotate` promotes it, and how long a retired one still decrypts: the time
         * identity providers are given to read the new certificates from the metadata. Days.
         */
        #[Range(min: 1, max: 90)]
        public int $samlKeyOverlapDays = 14,
    ) {
    }

    /**
     * Build the settings from `CLAVIA_*` variables, validating every one of them.
     *
     * @param array<string, string> $variables Variable name to raw value; names without
     *                                         the prefix are ignored, and an empty value
     *                                         counts as unset.
     *
     * @throws InvalidSettings When a value is malformed, out of bounds, or the
     *                         combination is one Clavia refuses to run with.
     */
    public static function fromEnvironment(array $variables): self
    {
        return new SettingsBuilder()->build($variables);
    }

    /**
     * A copy with some values replaced, unchecked.
     *
     * @internal For {@see SettingsBuilder}, which derives values before validating them.
     *
     * @param array<string, mixed> $changes Parameter name to new value.
     */
    public function with(array $changes): self
    {
        return clone($this, $changes);
    }

    /**
     * The environment variable that sets a constructor parameter: `rootDomain` is
     * `CLAVIA_ROOT_DOMAIN`.
     */
    public static function variableName(string $parameter): string
    {
        return self::VARIABLE_PREFIX . strtoupper((string) preg_replace('/(?<!^)[A-Z]/', '_$0', $parameter));
    }

    public function isDevelopment(): bool
    {
        return $this->env === Environment::Development;
    }

    /** Whether fine-grained authorization is on: `CLAVIA_FGA_URL` names a decision engine. */
    public function fineGrainedAuthorization(): bool
    {
        return $this->fgaUrl !== null;
    }

    /** The `From` address of every email: `CLAVIA_EMAIL_FROM`, or `no-reply@{rootDomain}`. */
    public function emailSender(): string
    {
        return $this->emailFrom ?? 'no-reply@' . $this->rootDomain;
    }

    /**
     * Configurations that are legitimate but should be a decision somebody made rather
     * than a default nobody noticed. Not fatal; the entry points report them.
     *
     * @return list<string>
     */
    public function warnings(): array
    {
        $warnings = [];

        if (! $this->passkeysEnabled && parse_url($this->issuerUrl, PHP_URL_SCHEME) !== 'https') {
            $warnings[] = 'Passkeys are off: they need the sign-in pages on https, and the issuer is '
                . $this->issuerUrl . '.';
        }
        if ($this->signingBackend !== 'postgres' || $this->samlKeyBackend->isRemote()) {
            // docs/design/multi-tenancy.md §2: the providers' key references are settings, the system tenant's;
            // another tenant's are named one by one (docs/design/multi-tenancy-organisations.md §5.5).
            $warnings[] = 'The settings name the system tenant\'s keys at the provider: every other tenant keeps its '
                . 'signing, encryption and SAML keys in the database, sealed with CLAVIA_SECRET_ENCRYPTION_KEY, '
                . 'unless they are named there for it (PUT /api/v1/tenants/{tenant_id}/keys).';
        }
        if ($this->passkeysEnabled && $this->webauthnRpId === $this->rootDomain) {
            // docs/design/multi-tenancy.md §7 rule 7: the id stays the system tenant's, and every tenant's
            // sign-in host (auth.{slug}.{root}) is under it.
            $warnings[] = 'CLAVIA_WEBAUTHN_RP_ID is ' . $this->rootDomain . ': the system tenant\'s passkeys can be '
                . 'asked for from any of its subdomains, every tenant\'s sign-in host among them. Only Clavia\'s '
                . 'pages, which never ask for them there, stand in between.';
        }
        if ($this->signingBackend === 'postgres' && $this->env === Environment::Production) {
            $warnings[] = 'CLAVIA_SIGNING_BACKEND=postgres in production keeps the private signing key in the '
                . 'database, where anyone holding both a backup and CLAVIA_SECRET_ENCRYPTION_KEY can mint '
                . 'tokens. Prefer aws-kms, gcp-kms or azure-key-vault.';
        }

        return $warnings;
    }
}
