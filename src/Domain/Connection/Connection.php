<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Connection;

use Clavia\Domain\Connection\Saml\SamlSettings;
use Clavia\Domain\Shared\InvalidValue;
use DateTimeImmutable;

/**
 * A way to sign in — what Auth0 calls a connection: a pool of accounts with passwords,
 * an email address alone, Google, GitHub, an OpenID Connect provider.
 *
 * An application signs people in through the connections enabled for it and no others:
 * its login page shows only those, and a session established through any other does
 * not count for it. Two switches on every connection:
 *
 * - `isEnabled`, the global one: off, and no application can use it, whatever its own
 *   list says;
 * - `isDomainConnection`: open to every *third-party* application, which can use no
 *   other kind. A stranger's application does not pick its way in; it gets what the
 *   operator opened to strangers. A first-party application goes by its own list
 *   alone, so opening a connection to strangers forces it on no application of ours.
 *
 * Two more settings belong to pools (database connections) alone:
 *
 * - `allowsSignUp`: people may create their own account in it, from the sign-up page;
 * - `requiresVerifiedEmail`: an account in it signs in with its password only once it has
 *   proved control of its address. With sign-up open, this is what stops somebody from
 *   registering a stranger's address and using it.
 *
 * One belongs to pools and to the `email` connection, where accounts are this server's own:
 *
 * - `offersPasskeys`: after a sign-in without one, a person is offered to make a passkey, once in a
 *   while, always free to say not now (docs/design/passkey-policies.md §5.4). An account from
 *   another provider is protected there, and is not asked here.
 *
 * One belongs to enterprise connections (OpenID Connect, SAML) alone:
 *
 * - `requiresProvisioning`: only the people a directory provisioned through SCIM sign in through
 *   it; nobody else's account is created on the way (docs/design/scim-provisioning.md §2). The
 *   directory then decides who gets in, and somebody it removed cannot come back by signing in.
 *
 * Every account belongs to exactly one connection: the pool it was created in, or the
 * external connection that created it.
 */
final readonly class Connection
{
    private const int MAX_DISPLAY_NAME_LENGTH = 120;

    private function __construct(
        public ConnectionName $name,
        public string $displayName,
        public ConnectionStrategy $strategy,
        public bool $isEnabled,
        public bool $isDomainConnection,
        public ?OidcSettings $oidc,
        public DateTimeImmutable $createdAt,
        public bool $allowsSignUp,
        public bool $requiresVerifiedEmail,
        public ?SamlSettings $saml = null,
        public bool $requiresProvisioning = false,
        public bool $offersPasskeys = false,
    ) {
    }

    /**
     * A new pool of accounts with passwords.
     *
     * @throws InvalidValue When the display name is blank, longer than 120 characters or not one line.
     */
    public static function pool(
        ConnectionName $name,
        string $displayName,
        bool $isEnabled,
        bool $isDomainConnection,
        DateTimeImmutable $now,
        bool $allowsSignUp = false,
        bool $requiresVerifiedEmail = false,
        bool $offersPasskeys = false,
    ): self {
        return self::reconstitute(
            $name,
            $displayName,
            ConnectionStrategy::Database,
            $isEnabled,
            $isDomainConnection,
            null,
            $now,
            $allowsSignUp,
            $requiresVerifiedEmail,
            offersPasskeys: $offersPasskeys,
        );
    }

    /**
     * A new OpenID Connect provider.
     *
     * @throws InvalidValue
     */
    public static function openIdProvider(
        ConnectionName $name,
        string $displayName,
        OidcSettings $oidc,
        bool $isEnabled,
        bool $isDomainConnection,
        DateTimeImmutable $now,
    ): self {
        return self::reconstitute(
            $name,
            $displayName,
            ConnectionStrategy::Oidc,
            $isEnabled,
            $isDomainConnection,
            $oidc,
            $now,
        );
    }

    /**
     * A new SAML 2.0 identity provider, read from its metadata.
     *
     * @throws InvalidValue
     */
    public static function samlProvider(
        ConnectionName $name,
        string $displayName,
        SamlSettings $saml,
        bool $isEnabled,
        bool $isDomainConnection,
        DateTimeImmutable $now,
    ): self {
        return self::reconstitute(
            $name,
            $displayName,
            ConnectionStrategy::Saml,
            $isEnabled,
            $isDomainConnection,
            null,
            $now,
            saml: $saml,
        );
    }

    /**
     * A connection read back from storage — or seeded, for the built-in ones. The same
     * rules apply.
     *
     * @throws InvalidValue When the display name is unusable, the OIDC settings are present on
     *                      anything but an OIDC connection or missing from one, or sign-up or a
     *                      verified address is asked of anything but a pool, or provisioning of
     *                      anything but an enterprise connection.
     */
    public static function reconstitute(
        ConnectionName $name,
        string $displayName,
        ConnectionStrategy $strategy,
        bool $isEnabled,
        bool $isDomainConnection,
        ?OidcSettings $oidc,
        DateTimeImmutable $createdAt,
        bool $allowsSignUp = false,
        bool $requiresVerifiedEmail = false,
        ?SamlSettings $saml = null,
        bool $requiresProvisioning = false,
        bool $offersPasskeys = false,
    ): self {
        self::checkDisplayName($displayName);
        if (($strategy === ConnectionStrategy::Oidc) !== ($oidc !== null)) {
            throw new InvalidValue('An OIDC connection, and only one, has OIDC settings.');
        }
        if (($strategy === ConnectionStrategy::Saml) !== ($saml !== null)) {
            throw new InvalidValue('A SAML connection, and only one, has SAML settings.');
        }
        if (($allowsSignUp || $requiresVerifiedEmail) && $strategy !== ConnectionStrategy::Database) {
            throw new InvalidValue('Only a database connection takes sign-ups or requires a verified address.');
        }
        if ($requiresProvisioning && $strategy !== ConnectionStrategy::Oidc && $strategy !== ConnectionStrategy::Saml) {
            throw new InvalidValue('Only an OIDC or SAML connection requires provisioning.');
        }
        if (
            $offersPasskeys
            && $strategy !== ConnectionStrategy::Database
            && $strategy !== ConnectionStrategy::Passwordless
        ) {
            throw new InvalidValue('Only a database connection or the email connection offers passkeys.');
        }

        return new self(
            $name,
            $displayName,
            $strategy,
            $isEnabled,
            $isDomainConnection,
            $oidc,
            $createdAt,
            $allowsSignUp,
            $requiresVerifiedEmail,
            $saml,
            $requiresProvisioning,
            $offersPasskeys,
        );
    }

    /**
     * The same connection with its switches and its label changed; null leaves one as it is.
     *
     * Turning one off takes effect at the next sign-in: sessions established through it
     * stand until they end. Requiring a verified address takes effect at the next password
     * sign-in of each unverified account; requiring provisioning, at the next sign-in through it.
     *
     * @throws InvalidValue When sign-up or a verified address is asked of anything but a pool,
     *                      provisioning of anything but an enterprise connection, or passkeys offered
     *                      by anything but a pool or the `email` connection.
     */
    public function switched(
        ?bool $isEnabled,
        ?bool $isDomainConnection,
        ?string $displayName,
        ?bool $allowsSignUp = null,
        ?bool $requiresVerifiedEmail = null,
        ?bool $requiresProvisioning = null,
        ?bool $offersPasskeys = null,
    ): self {
        return self::reconstitute(
            $this->name,
            $displayName ?? $this->displayName,
            $this->strategy,
            $isEnabled ?? $this->isEnabled,
            $isDomainConnection ?? $this->isDomainConnection,
            $this->oidc,
            $this->createdAt,
            $allowsSignUp ?? $this->allowsSignUp,
            $requiresVerifiedEmail ?? $this->requiresVerifiedEmail,
            $this->saml,
            $requiresProvisioning ?? $this->requiresProvisioning,
            $offersPasskeys ?? $this->offersPasskeys,
        );
    }

    /**
     * The same OIDC connection pointed at new provider settings.
     *
     * @throws InvalidValue When this is not an OIDC connection.
     */
    public function withOidc(OidcSettings $oidc): self
    {
        if ($this->strategy !== ConnectionStrategy::Oidc) {
            throw new InvalidValue('Only an OIDC connection has OIDC settings.');
        }

        return self::reconstitute(
            $this->name,
            $this->displayName,
            $this->strategy,
            $this->isEnabled,
            $this->isDomainConnection,
            $oidc,
            $this->createdAt,
            requiresProvisioning: $this->requiresProvisioning,
        );
    }

    /**
     * The same SAML connection with its identity provider's settings replaced (a metadata refresh).
     *
     * @throws InvalidValue When this is not a SAML connection.
     */
    public function withSaml(SamlSettings $saml): self
    {
        if ($this->strategy !== ConnectionStrategy::Saml) {
            throw new InvalidValue('Only a SAML connection has SAML settings.');
        }

        return clone($this, ['saml' => $saml]);
    }

    /**
     * Whether it may be deleted at all — leaving aside the accounts and identities that
     * depend on it, which the caller checks.
     *
     * @throws BuiltInConnection When it is a social connection, the passwordless one or the default
     *                           pool: the code's, switched off rather than deleted.
     */
    public function assertDeletable(): void
    {
        if ($this->isBuiltIn()) {
            throw BuiltInConnection::deletion($this);
        }
    }

    /** Part of the code's catalogue — switchable, never created or deleted. */
    public function isBuiltIn(): bool
    {
        return $this->strategy === ConnectionStrategy::Social
            || $this->strategy === ConnectionStrategy::Passwordless
            || $this->name->value === ConnectionName::DEFAULT_POOL;
    }

    public function isDatabase(): bool
    {
        return $this->strategy === ConnectionStrategy::Database;
    }

    /** Signs people in with a code or a link sent to their address. */
    public function isPasswordless(): bool
    {
        return $this->strategy === ConnectionStrategy::Passwordless;
    }

    /** Whether a directory may provision its accounts: a pool, OIDC or SAML. */
    public function isProvisionable(): bool
    {
        return $this->strategy->isProvisionable();
    }

    /** Signs people in at another party — social, OIDC or SAML — rather than here. */
    public function isExternal(): bool
    {
        return $this->strategy->isExternal();
    }

    /**
     * @throws InvalidValue
     */
    private static function checkDisplayName(string $displayName): void
    {
        if (
            ! mb_check_encoding($displayName, 'UTF-8')
            || trim($displayName) === ''
            || mb_strlen($displayName, 'UTF-8') > self::MAX_DISPLAY_NAME_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $displayName) === 1
        ) {
            throw new InvalidValue('A connection display name is one line of 1 to 120 characters.');
        }
    }
}
