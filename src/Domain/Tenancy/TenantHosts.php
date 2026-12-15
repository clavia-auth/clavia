<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

/**
 * Every address a tenant's surfaces are built from (docs/design/multi-tenancy.md §2, §4): its two
 * hosts, its issuer, its WebAuthn origin and relying party id, its system APIs' identifiers and its
 * SCIM base URL.
 *
 * The system tenant's are what the settings named before tenants existed, byte for byte. Another
 * tenant's are derived from its slug: `auth.{slug}.{root}` is its issuer's host, the origin its
 * passkeys belong to and their relying party id, so no tenant shares an origin with another.
 */
final readonly class TenantHosts
{
    /**
     * @param non-empty-string $authHost
     * @param non-empty-string $managementHost
     * @param non-empty-string $issuer
     * @param non-empty-string $webauthnOrigin
     * @param non-empty-string $relyingPartyId
     * @param non-empty-string $managementApiAudience
     * @param non-empty-string $authorizationApiAudience
     * @param non-empty-string $scimBaseUrl
     */
    private function __construct(
        public string $authHost,
        public string $managementHost,
        public string $issuer,
        public string $webauthnOrigin,
        public string $relyingPartyId,
        public string $managementApiAudience,
        public string $authorizationApiAudience,
        public string $scimBaseUrl,
    ) {
    }

    public static function of(TenantIdentity $tenant, InstanceAddresses $instance): self
    {
        $port = $instance->issuerPort === null ? '' : ':' . $instance->issuerPort;

        if ($tenant->slug === null) {
            $managementHost = 'management.' . $instance->rootDomain;

            return new self(
                authHost: 'auth.' . $instance->rootDomain,
                managementHost: $managementHost,
                issuer: $instance->systemIssuer,
                webauthnOrigin: $instance->issuerScheme . '://' . $instance->issuerHost . $port,
                relyingPartyId: $instance->systemRelyingPartyId,
                managementApiAudience: $instance->systemManagementApiIdentifier
                    ?? 'https://' . $managementHost . '/api/v1/',
                authorizationApiAudience: 'https://' . $managementHost . '/access',
                scimBaseUrl: 'https://' . $managementHost . '/scim/v2',
            );
        }

        $authHost = 'auth.' . $tenant->slug->value . '.' . $instance->rootDomain;
        $managementHost = 'management.' . $tenant->slug->value . '.' . $instance->rootDomain;
        $origin = $instance->issuerScheme . '://' . $authHost . $port;

        return new self(
            authHost: $authHost,
            managementHost: $managementHost,
            issuer: $origin,
            webauthnOrigin: $origin,
            relyingPartyId: $authHost,
            managementApiAudience: 'https://' . $managementHost . '/api/v1/',
            authorizationApiAudience: 'https://' . $managementHost . '/access',
            scimBaseUrl: 'https://' . $managementHost . '/scim/v2',
        );
    }
}
