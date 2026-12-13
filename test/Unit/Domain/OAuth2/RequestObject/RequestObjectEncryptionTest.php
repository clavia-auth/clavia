<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\OAuth2\RequestObject;

use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectEncryption;
use Clavia\Domain\Shared\InvalidValue;
use PHPUnit\Framework\TestCase;

/** OpenID Connect Dynamic Client Registration §2: `request_object_encryption_alg` and `_enc`. */
final class RequestObjectEncryptionTest extends TestCase
{
    public function testNothingDeclaredIsNoPin(): void
    {
        self::assertNull(RequestObjectEncryption::of(null, null));
    }

    public function testBothDeclaredAreTheOnlyOnesAccepted(): void
    {
        $pins = RequestObjectEncryption::of(EncryptionAlgorithm::RsaOaep256, ContentEncryption::A256Gcm);

        self::assertNotNull($pins);
        self::assertSame([EncryptionAlgorithm::RsaOaep256], $pins->algorithms());
        self::assertSame([ContentEncryption::A256Gcm], $pins->encryptions());
    }

    /** §2: "If request_object_encryption_alg is specified, the default for this value is A128CBC-HS256." */
    public function testAnAlgorithmAloneMeansA128CbcHs256AndIsKeptAsDeclared(): void
    {
        $pins = RequestObjectEncryption::of(EncryptionAlgorithm::RsaOaep256, null);

        self::assertNotNull($pins);
        self::assertSame([ContentEncryption::A128CbcHs256], $pins->encryptions());
        self::assertNull($pins->encryption, 'The default is applied when read, never stored.');
    }

    /** §2: "When request_object_encryption_enc is included, request_object_encryption_alg MUST also be provided." */
    public function testAContentEncryptionWithoutAnAlgorithmIsRefused(): void
    {
        $this->expectException(InvalidValue::class);
        RequestObjectEncryption::of(null, ContentEncryption::A256Gcm);
    }
}
