<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use Clavia\Domain\Shared\InvalidValue;
use Uri\Rfc3986\Uri;

/**
 * Where this instance lives: the root domain every tenant's hosts are under, and the addresses the
 * system tenant was configured with (docs/design/multi-tenancy.md §3).
 *
 * The system tenant's issuer, relying party id and Management API identifier are settings
 * (`CLAVIA_ISSUER_URL`, `CLAVIA_WEBAUTHN_RP_ID`, `CLAVIA_MANAGEMENT_API_IDENTIFIER`), kept as they
 * were so that no relying party notices tenants arrive. Every other tenant's are derived, and take
 * the system issuer's scheme and port, so a development port carries over.
 */
final readonly class InstanceAddresses
{
    /**
     * @param non-empty-string      $rootDomain
     * @param non-empty-string      $systemIssuer
     * @param non-empty-string      $issuerScheme
     * @param non-empty-string      $issuerHost
     * @param non-empty-string      $systemRelyingPartyId
     * @param non-empty-string|null $systemManagementApiIdentifier
     */
    private function __construct(
        public string $rootDomain,
        public string $systemIssuer,
        public string $issuerScheme,
        public string $issuerHost,
        public ?int $issuerPort,
        public string $systemRelyingPartyId,
        public ?string $systemManagementApiIdentifier,
    ) {
    }

    /**
     * @throws InvalidValue When the root domain or the relying party id is empty, or the issuer is
     *                      not an http or https URL with a host.
     */
    public static function of(
        string $rootDomain,
        string $systemIssuer,
        string $systemRelyingPartyId,
        ?string $systemManagementApiIdentifier,
    ): self {
        $issuer = Uri::parse($systemIssuer);
        $scheme = $issuer?->getScheme();
        $host = $issuer?->getHost();
        if ($issuer === null || ($scheme !== 'https' && $scheme !== 'http') || $host === null || $host === '') {
            throw new InvalidValue('The issuer is an http or https URL with a host.');
        }
        if ($rootDomain === '' || $systemIssuer === '' || $systemRelyingPartyId === '') {
            throw new InvalidValue('The root domain and the relying party id are required.');
        }

        return new self(
            $rootDomain,
            $systemIssuer,
            $scheme,
            strtolower($host),
            $issuer->getPort(),
            $systemRelyingPartyId,
            $systemManagementApiIdentifier === '' ? null : $systemManagementApiIdentifier,
        );
    }
}
