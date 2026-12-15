<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Passkey;

use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Authentication\Passkey\RelyingParty;
use Clavia\Domain\Shared\InvalidValue;

/**
 * The WebAuthn relying party of the tenant in scope (docs/design/multi-tenancy.md §7 rule 7): its id
 * and origin are the tenant's (`CLAVIA_WEBAUTHN_RP_ID` and the issuer's origin for the system tenant,
 * the tenant's auth host for every other), its name the instance's. Asked at each ceremony, never kept,
 * so a passkey always belongs to the host the ceremony runs on.
 */
final readonly class RelyingParties
{
    /** @param non-empty-string $name What an authenticator shows: `CLAVIA_WEBAUTHN_RP_NAME`. */
    public function __construct(private CurrentHosts $tenant, private string $name)
    {
    }

    /**
     * @throws InvalidValue When the tenant's origin is not https: passkeys need the sign-in pages on https.
     */
    public function current(): RelyingParty
    {
        $hosts = $this->tenant->hosts();

        return RelyingParty::of($hosts->relyingPartyId, $this->name, $hosts->webauthnOrigin);
    }
}
