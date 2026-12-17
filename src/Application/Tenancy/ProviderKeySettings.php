<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

/**
 * What the instance says of its providers' keys (docs/design/multi-tenancy-organisations.md §2): whether the token
 * signers' backend (`CLAVIA_SIGNING_BACKEND`, signing and encryption keys) and the SAML keys' backend
 * (`CLAVIA_SAML_KEY_BACKEND`) are providers, and the references the system tenant's settings name, which no other
 * tenant may. Handed to the use cases by their factories, never read by them.
 */
final readonly class ProviderKeySettings
{
    /** @param array<string, list<string>> $systemReferences By {@see \Clavia\Domain\Tenancy\KeyUsage} value. */
    public function __construct(
        public bool $signingAtProvider,
        public bool $samlAtProvider,
        public array $systemReferences,
    ) {
    }
}
