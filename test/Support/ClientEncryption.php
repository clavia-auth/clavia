<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Adapter\Secondary\Signing\X509\RsaPublicKey;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Shared\Base64Url;
use RuntimeException;

/** What a client does with an encryption key the JWKS publishes: encrypt a content key to it. */
final class ClientEncryption
{
    /** RSA-OAEP-256 (RFC 7518 §4.3): OAEP with SHA-256 and MGF1-SHA-256. */
    public static function encryptTo(EncryptionJwk $jwk, string $contentKey, string $digest = 'sha256'): string
    {
        if (! openssl_public_encrypt($contentKey, $encrypted, self::pem($jwk), OPENSSL_PKCS1_OAEP_PADDING, $digest)) {
            throw new RuntimeException('OpenSSL could not encrypt to the key.');
        }

        return $encrypted;
    }

    /** RSAES-PKCS1-v1_5, which this server never decrypts (RFC 8725 §3.2 warns against it). */
    public static function encryptWithPkcs1To(EncryptionJwk $jwk, string $contentKey): string
    {
        if (! openssl_public_encrypt($contentKey, $encrypted, self::pem($jwk), OPENSSL_PKCS1_PADDING)) {
            throw new RuntimeException('OpenSSL could not encrypt to the key.');
        }

        return $encrypted;
    }

    private static function pem(EncryptionJwk $jwk): string
    {
        $members = $jwk->toArray();

        return RsaPublicKey::pem(Base64Url::decode($members['n']), Base64Url::decode($members['e']));
    }

    private function __construct()
    {
    }
}
