<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Shared;

use Clavia\Domain\Tenancy\TenantHosts;

/**
 * The protection space a bearer challenge names (RFC 6750 §3, RFC 9110 §11.5): the issuer for the
 * OpenID Connect endpoints, each system API's identifier for its own paths. Always the tenant in
 * scope's, so a challenge never names another tenant.
 */
enum ChallengeRealm
{
    case Issuer;
    case ManagementApi;
    case AuthorizationApi;

    /** @return non-empty-string */
    public function of(TenantHosts $hosts): string
    {
        return match ($this) {
            self::Issuer => $hosts->issuer,
            self::ManagementApi => $hosts->managementApiAudience,
            self::AuthorizationApi => $hosts->authorizationApiAudience,
        };
    }
}
