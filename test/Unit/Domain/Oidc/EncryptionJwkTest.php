<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Oidc;

use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class EncryptionJwkTest extends TestCase
{
    /** The RSA key of RFC 7638 §3.1. */
    private const string N = '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1'
        . 'L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-'
        . '5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-'
        . '65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD0'
        . '8qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-'
        . 'kEgU8awapJzKnqDKgw';

    private const string KID = 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs';

    public function testTheKidIsTheRfc7638ThumbprintAndOnlyPublicMembersArePublished(): void
    {
        $jwk = EncryptionJwk::rsa(Base64Url::decode(self::N), Base64Url::decode('AQAB'));

        self::assertSame(self::KID, $jwk->kid, 'RFC 7638 §3.1 gives the result.');
        self::assertSame(2048, $jwk->bits());
        self::assertSame(
            self::members(),
            $jwk->toArray(),
        );
        self::assertEquals($jwk, EncryptionJwk::fromArray($jwk->toArray()));
    }

    public function testLeadingZeroOctetsAreDropped(): void
    {
        self::assertSame(
            self::KID,
            EncryptionJwk::rsa("\0" . Base64Url::decode(self::N), "\0\0" . Base64Url::decode('AQAB'))->kid,
            'RFC 7518 §6.3.1.1: not zero-padded.',
        );
    }

    /** @return iterable<string, array{array<string, string>}> */
    public static function refused(): iterable
    {
        $good = self::members();

        yield 'a private member' => [[...$good, 'd' => 'AQAB']];
        yield 'a signing key' => [[...$good, 'use' => 'sig']];
        yield 'another algorithm' => [[...$good, 'alg' => 'RSA-OAEP']];
        yield 'not RSA' => [[...$good, 'kty' => 'EC']];
        yield 'a kid that is not its thumbprint' => [[...$good, 'kid' => 'mine']];
        yield 'no modulus' => [array_diff_key($good, ['n' => true])];
        yield 'a zero modulus' => [[...$good, 'n' => 'AA']];
    }

    /** @param array<string, string> $jwk */
    #[DataProvider('refused')]
    public function testAKeyThatIsNotAnRsaOaep256PublicKeyIsRefused(array $jwk): void
    {
        $this->expectException(InvalidValue::class);
        EncryptionJwk::fromArray($jwk);
    }

    /** @return array<string, string> */
    private static function members(): array
    {
        return [
            'kty' => 'RSA',
            'use' => 'enc',
            'alg' => 'RSA-OAEP-256',
            'kid' => self::KID,
            'n' => self::N,
            'e' => 'AQAB',
        ];
    }
}
