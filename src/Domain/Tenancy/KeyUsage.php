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
 * What a key a tenant keeps at the instance's provider is for (docs/design/multi-tenancy-organisations.md §2, *Keys
 * for tenants other than the system one*): the keys tokens are signed with and request objects encrypted to, on
 * `CLAVIA_SIGNING_BACKEND`'s provider, and the SAML service provider's pair, on `CLAVIA_SAML_KEY_BACKEND`'s.
 */
enum KeyUsage: string
{
    case Signing = 'signing';
    case Encryption = 'encryption';
    case SamlSigning = 'saml_signing';
    case SamlEncryption = 'saml_encryption';

    /** Whether the key signs (a token, a certificate, a SAML request); otherwise it decrypts a content key. */
    public function signs(): bool
    {
        return $this === self::Signing || $this === self::SamlSigning;
    }

    /** Whether the key is the SAML service provider's, on its own backend. */
    public function isSaml(): bool
    {
        return $this === self::SamlSigning || $this === self::SamlEncryption;
    }

    /** Whether a key of this usage is kept, retired, after it is replaced: a SAML signing key is not. */
    public function keepsRetiredKeys(): bool
    {
        return $this !== self::SamlSigning;
    }
}
