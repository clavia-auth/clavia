<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Client;

use Clavia\Domain\Client\ClientJwk;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * One public key a client registers (RFC 7517 §4; docs/design/signed-authorization-requests.md §4).
 */
final class ClientJwkTest extends TestCase
{
    public function testAnRsaKeyIsKeptWithItsPublicMembersSorted(): void
    {
        $key = ClientJwk::fromArray(['kty' => 'RSA', 'kid' => 'k1', 'n' => self::modulus(2048), 'e' => 'AQAB']);

        self::assertSame(['e', 'kid', 'kty', 'n'], array_keys($key->toArray()));
        self::assertSame('k1', $key->kid());
        self::assertTrue($key->suits(RequestObjectAlgorithm::RS256));
        self::assertFalse($key->suits(RequestObjectAlgorithm::ES256));
    }

    public function testAnEcKeyOnP256SuitsEs256Only(): void
    {
        $key = ClientJwk::fromArray(self::ec());

        self::assertNull($key->kid());
        self::assertTrue($key->suits(RequestObjectAlgorithm::ES256));
        self::assertFalse($key->suits(RequestObjectAlgorithm::RS256));
        self::assertFalse($key->suits(RequestObjectAlgorithm::Ed25519));
    }

    public function testAnOkpKeyOnEd25519SuitsBothEdwardsNames(): void
    {
        $key = ClientJwk::fromArray(['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::bytes(32)]);

        self::assertTrue($key->suits(RequestObjectAlgorithm::Ed25519));
        self::assertTrue($key->suits(RequestObjectAlgorithm::EdDSA));
        self::assertFalse($key->suits(RequestObjectAlgorithm::ES256));
    }

    /** RFC 7517 §4.4: a key that names its algorithm is used with that one only. */
    public function testAKeyNamingAnAlgorithmSuitsThatOneOnly(): void
    {
        $key = ClientJwk::fromArray(['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::bytes(32), 'alg' => 'Ed25519']);

        self::assertTrue($key->suits(RequestObjectAlgorithm::Ed25519));
        self::assertFalse($key->suits(RequestObjectAlgorithm::EdDSA));
    }

    /** Only what a verification reads is kept: a certificate chain or an extension is dropped. */
    public function testMembersAVerificationDoesNotReadAreDropped(): void
    {
        $key = ClientJwk::fromArray(self::ec() + [
            'use' => 'sig',
            'key_ops' => ['verify'],
            'x5c' => ['MIIB...'],
            'ext' => true,
        ]);

        self::assertSame(['crv', 'key_ops', 'kty', 'use', 'x', 'y'], array_keys($key->toArray()));
    }

    /** A private member means the private half has left the client: refused, never stripped. */
    #[DataProvider('privateMembers')]
    public function testAKeyCarryingAPrivateMemberIsRefused(string $member): void
    {
        $this->expectException(InvalidValue::class);
        $this->expectExceptionMessageIsOrContains(sprintf("private member '%s'", $member));

        ClientJwk::fromArray(self::ec() + [$member => self::bytes(32)]);
    }

    /** @return iterable<string, array{string}> */
    public static function privateMembers(): iterable
    {
        foreach (['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] as $member) {
            yield $member => [$member];
        }
    }

    /**
     * @param array<string, mixed> $jwk
     */
    #[DataProvider('refused')]
    public function testAKeyThisServerCannotVerifyWithIsRefused(array $jwk): void
    {
        $this->expectException(InvalidValue::class);

        ClientJwk::fromArray($jwk);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function refused(): iterable
    {
        yield 'no key type' => [['n' => self::modulus(2048), 'e' => 'AQAB']];
        // A MAC key: anybody holding it could sign as the client (RFC 8725 §3.1).
        yield 'a symmetric key' => [['kty' => 'oct']];
        yield 'an RSA key of 1024 bits' => [['kty' => 'RSA', 'n' => self::modulus(1024), 'e' => 'AQAB']];
        yield 'an RSA key of 2047 bits' => [['kty' => 'RSA', 'n' => self::modulus(2047), 'e' => 'AQAB']];
        // Bounds on work: a verification by a larger key costs more than it should.
        yield 'an RSA key of 8200 bits' => [['kty' => 'RSA', 'n' => self::modulus(8200), 'e' => 'AQAB']];
        yield 'an RSA exponent of five bytes' => [['kty' => 'RSA', 'n' => self::modulus(2048), 'e' => self::bytes(5)]];
        yield 'an even RSA exponent' => [['kty' => 'RSA', 'n' => self::modulus(2048), 'e' => Base64Url::encode("\2")]];
        yield 'an RSA exponent of one' => [
            ['kty' => 'RSA', 'n' => self::modulus(2048), 'e' => Base64Url::encode("\1")],
        ];
        // RFC 7518 §6.3.1.1: as few bytes as the value takes.
        yield 'a modulus with a leading zero' => [
            ['kty' => 'RSA', 'n' => Base64Url::encode("\0" . Base64Url::decode(self::modulus(2048))), 'e' => 'AQAB'],
        ];
        yield 'a padded modulus' => [['kty' => 'RSA', 'n' => self::modulus(2048) . '=', 'e' => 'AQAB']];
        yield 'no exponent' => [['kty' => 'RSA', 'n' => self::modulus(2048)]];
        yield 'an EC key on P-384' => [['crv' => 'P-384'] + self::ec()];
        yield 'an EC key without y' => [['kty' => 'EC', 'crv' => 'P-256', 'x' => self::bytes(32)]];
        yield 'a short coordinate' => [['x' => self::bytes(31)] + self::ec()];
        yield 'an OKP key on X25519' => [['kty' => 'OKP', 'crv' => 'X25519', 'x' => self::bytes(32)]];
        yield 'an encryption key' => [['use' => 'enc'] + self::ec()];
        yield 'a key for signing' => [['key_ops' => ['sign']] + self::ec()];
        yield 'an empty kid' => [['kid' => ''] + self::ec()];
        yield 'a kid that is no string' => [['kid' => 7] + self::ec()];
        yield 'a long kid' => [['kid' => str_repeat('k', 257)] + self::ec()];
        // Not accepted for request objects: a MAC, `none`, and PS256 (docs/design/dpop.md §11).
        yield 'HS256' => [['alg' => 'HS256'] + self::ec()];
        yield 'none' => [['alg' => 'none'] + self::ec()];
        yield 'PS256' => [['kty' => 'RSA', 'n' => self::modulus(2048), 'e' => 'AQAB', 'alg' => 'PS256']];
        yield 'an algorithm for another key type' => [['alg' => 'RS256'] + self::ec()];
    }

    /** The bounds themselves are taken: 8192 bits, and an exponent of four bytes. */
    public function testTheLargestRsaKeyIsTaken(): void
    {
        $key = ClientJwk::fromArray(['kty' => 'RSA', 'n' => self::modulus(8192), 'e' => Base64Url::encode("\1\0\0\1")]);

        self::assertTrue($key->suits(RequestObjectAlgorithm::RS256));
    }

    /** @return array{kty: string, crv: string, x: string, y: string} */
    private static function ec(): array
    {
        return ['kty' => 'EC', 'crv' => 'P-256', 'x' => self::bytes(32), 'y' => self::bytes(32)];
    }

    /** A modulus of exactly `$bits` bits: its first byte has its top bit where `$bits` says. */
    private static function modulus(int $bits): string
    {
        $bytes = intdiv($bits + 7, 8);
        $top = $bits % 8 === 0 ? 0x80 : 1 << ($bits % 8 - 1);

        return Base64Url::encode(chr($top) . str_repeat("\xA5", $bytes - 1));
    }

    private static function bytes(int $length): string
    {
        return Base64Url::encode(str_repeat("\x5A", $length));
    }
}
