<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\X509;

use Clavia\Domain\Connection\Saml\ServiceProviderKeyUsage;

/**
 * What a certificate says its key is for: the `keyUsage` extension (RFC 5280 §4.2.1.3) of each
 * certificate {@see SelfSignedCertificate} builds. One key, one usage.
 */
enum KeyUsage
{
    /** `digitalSignature`: a token signing key, which signs tokens and its own certificate. */
    case Signing;

    /**
     * `digitalSignature` and `keyCertSign`: the SAML service provider's signing key, which also signs
     * its pair's encryption certificate.
     */
    case SigningAndCertificates;

    /** `keyEncipherment`: the SAML service provider's encryption key, which receives content keys. */
    case Encryption;

    public static function ofServiceProviderKey(ServiceProviderKeyUsage $usage): self
    {
        return match ($usage) {
            ServiceProviderKeyUsage::Signing => self::SigningAndCertificates,
            ServiceProviderKeyUsage::Encryption => self::Encryption,
        };
    }

    /**
     * The `KeyUsage` BIT STRING's content byte, bit 0 first, and its unused trailing bits (X.690
     * §11.2.2: trailing zero bits are left out of a named bit list's DER).
     *
     * @return array{string, int}
     */
    public function bits(): array
    {
        return match ($this) {
            // digitalSignature (bit 0): 1000 0000, seven bits of padding.
            self::Signing => ["\x80", 7],
            // digitalSignature (bit 0) and keyCertSign (bit 5): 1000 0100, two bits of padding.
            self::SigningAndCertificates => ["\x84", 2],
            // keyEncipherment (bit 2): 0010 0000, five bits of padding.
            self::Encryption => ["\x20", 5],
        };
    }
}
