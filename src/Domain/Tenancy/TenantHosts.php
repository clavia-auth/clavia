<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use Clavia\Domain\Shared\Audience;

/**
 * Every address a tenant's surfaces are built from (docs/design/multi-tenancy.md §2, §4): its two
 * hosts, its issuer, its WebAuthn origin and relying party id, its system APIs' identifiers and its
 * SCIM base URL.
 *
 * The system tenant's are what the settings named before tenants existed, byte for byte. Another
 * tenant's are derived from its slug: `auth.{slug}.{root}` is its issuer's host, the origin its
 * passkeys belong to and their relying party id, so no tenant shares an origin with another.
 *
 * Reached at one of its custom domains, a tenant's sign-in host, issuer, origin and relying party id are
 * the domain's ({@see $customDomain}); its management host and APIs stay its own.
 */
final readonly class TenantHosts
{
    /**
     * @param non-empty-string $authHost
     * @param non-empty-string $managementHost
     * @param non-empty-string $issuer
     * @param non-empty-string $issuerHost
     * @param non-empty-string $webauthnOrigin
     * @param non-empty-string $relyingPartyId
     * @param non-empty-string $managementApiAudience
     * @param non-empty-string $authorizationApiAudience
     * @param non-empty-string $scimBaseUrl
     * @param bool             $system       Whether these are the system tenant's, which manages the others.
     * @param CustomDomainName|null $customDomain The custom domain these are reached at, null for the tenant's
     *                                            own hosts.
     */
    private function __construct(
        public string $authHost,
        public string $managementHost,
        public string $issuer,
        public string $issuerHost,
        public string $webauthnOrigin,
        public string $relyingPartyId,
        public string $managementApiAudience,
        public string $authorizationApiAudience,
        public string $scimBaseUrl,
        public bool $system = false,
        public ?CustomDomainName $customDomain = null,
    ) {
    }

    public static function of(TenantIdentity $tenant, InstanceAddresses $instance): self
    {
        $port = $instance->issuerPort === null ? '' : ':' . $instance->issuerPort;
        $derived = self::derived($tenant, $instance, $port);
        $domain = $tenant->customDomain;
        if ($domain === null) {
            return $derived;
        }

        // An issuer of its own (docs/design/multi-tenancy-organisations.md §10, question 1): the sign-in
        // host, its origin and its passkeys' relying party are the domain; the management host, and so
        // every API's audience, stays the derived one, which a custom domain never replaces (§1).
        $origin = $instance->issuerScheme . '://' . $domain->value . $port;

        return clone($derived, [
            'authHost' => $domain->value,
            'issuer' => $origin,
            'issuerHost' => $domain->value,
            'webauthnOrigin' => $origin,
            'relyingPartyId' => $domain->value,
            'customDomain' => $domain,
        ]);
    }

    private static function derived(TenantIdentity $tenant, InstanceAddresses $instance, string $port): self
    {

        if ($tenant->slug === null) {
            $managementHost = 'management.' . $instance->rootDomain;

            return new self(
                authHost: 'auth.' . $instance->rootDomain,
                managementHost: $managementHost,
                issuer: $instance->systemIssuer,
                issuerHost: $instance->issuerHost,
                webauthnOrigin: $instance->issuerScheme . '://' . $instance->issuerHost . $port,
                relyingPartyId: $instance->systemRelyingPartyId,
                managementApiAudience: $instance->systemManagementApiIdentifier
                    ?? 'https://' . $managementHost . '/api/v1/',
                authorizationApiAudience: 'https://' . $managementHost . '/access',
                scimBaseUrl: 'https://' . $managementHost . '/scim/v2',
                system: true,
            );
        }

        $authHost = 'auth.' . $tenant->slug->value . '.' . $instance->rootDomain;
        $managementHost = 'management.' . $tenant->slug->value . '.' . $instance->rootDomain;
        $origin = $instance->issuerScheme . '://' . $authHost . $port;

        return new self(
            authHost: $authHost,
            managementHost: $managementHost,
            issuer: $origin,
            issuerHost: $authHost,
            webauthnOrigin: $origin,
            relyingPartyId: $authHost,
            managementApiAudience: 'https://' . $managementHost . '/api/v1/',
            authorizationApiAudience: 'https://' . $managementHost . '/access',
            scimBaseUrl: 'https://' . $managementHost . '/scim/v2',
        );
    }

    /**
     * The management host's origin: what a DPoP proof's `htu` names on the Management, SCIM and
     * Authorization APIs, and the AuthZEN decision point's identifier.
     *
     * @return non-empty-string
     */
    public function managementOrigin(): string
    {
        return 'https://' . $this->managementHost;
    }

    /** The Management API's identifier, as the audience its tokens carry. */
    public function managementApi(): Audience
    {
        return Audience::fromString($this->managementApiAudience);
    }

    /** The Authorization API's identifier, as the audience its tokens carry. */
    public function authorizationApi(): Audience
    {
        return Audience::fromString($this->authorizationApiAudience);
    }
}
