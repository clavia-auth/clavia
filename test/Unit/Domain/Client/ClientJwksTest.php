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
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;
use PHPUnit\Framework\TestCase;

/**
 * The keys a client registers, as a set (RFC 7517 §5; docs/design/signed-authorization-requests.md §4).
 */
final class ClientJwksTest extends TestCase
{
    public function testASetRoundTripsThroughItsStoredForm(): void
    {
        $set = ClientJwks::of([self::ec('a'), self::okp('b')]);

        $read = ClientJwks::fromJson($set->toJson());

        self::assertSame($set->toArray(), $read->toArray());
        self::assertCount(2, $read->keys);
    }

    public function testASetHoldsOneToTenKeys(): void
    {
        ClientJwks::of(array_map(static fn (int $i): ClientJwk => self::ec('k' . $i), range(1, 10)));

        $this->expectException(InvalidValue::class);
        ClientJwks::of(array_map(static fn (int $i): ClientJwk => self::ec('k' . $i), range(1, 11)));
    }

    public function testAnEmptySetIsRefused(): void
    {
        $this->expectException(InvalidValue::class);

        ClientJwks::of([]);
    }

    /** A `kid` names one key, or it names nothing. */
    public function testNoTwoKeysShareAKid(): void
    {
        $this->expectException(InvalidValue::class);

        ClientJwks::of([self::ec('same'), self::okp('same')]);
    }

    public function testKeysWithoutAKidMaySitSideBySide(): void
    {
        self::assertCount(2, ClientJwks::of([self::ec(null), self::okp(null)])->keys);
    }

    public function testASetOverSixteenKibIsRefused(): void
    {
        $rsa = static fn (int $i): ClientJwk => ClientJwk::fromArray([
            'kty' => 'RSA',
            // Ten of the largest keys, each with the longest `kid`: just past 16 KiB.
            'kid' => str_pad((string) $i, 256, 'k'),
            'n' => Base64Url::encode("\x80" . str_repeat("\xA5", 1023)),
            'e' => 'AQAB',
        ]);

        $this->expectException(InvalidValue::class);
        $this->expectExceptionMessageIsOrContains('16 KiB');

        ClientJwks::of(array_map($rsa, range(1, 10)));
    }

    public function testAStoredFormThatIsNoSetIsRefused(): void
    {
        $this->expectException(InvalidValue::class);

        ClientJwks::fromJson('{"keys": {}}');
    }

    public function testTheKeyAKidNamesIsTheOneUsed(): void
    {
        $set = ClientJwks::of([self::ec('a'), self::ec('b')]);

        self::assertSame('b', $set->keyFor('b', RequestObjectAlgorithm::ES256)?->kid());
        self::assertNull($set->keyFor('c', RequestObjectAlgorithm::ES256), 'a kid nobody holds');
        self::assertNull($set->keyFor('a', RequestObjectAlgorithm::RS256), 'a key of another type');
    }

    /** Without a `kid`, only one key may suit the algorithm: keys are never tried in turn. */
    public function testWithoutAKidOnlyASingleSuitableKeyIsUsed(): void
    {
        $one = ClientJwks::of([self::ec('a'), self::okp('b')]);
        self::assertSame('a', $one->keyFor(null, RequestObjectAlgorithm::ES256)?->kid());
        self::assertSame('b', $one->keyFor(null, RequestObjectAlgorithm::Ed25519)?->kid());

        $two = ClientJwks::of([self::ec('a'), self::ec('b')]);
        self::assertNull($two->keyFor(null, RequestObjectAlgorithm::ES256));
        self::assertTrue($two->hasKeyFor(RequestObjectAlgorithm::ES256));
        self::assertFalse($two->hasKeyFor(RequestObjectAlgorithm::RS256));
    }

    private static function ec(?string $kid): ClientJwk
    {
        return ClientJwk::fromArray(array_filter([
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => Base64Url::encode(random_bytes(32)),
            'y' => Base64Url::encode(random_bytes(32)),
            'kid' => $kid,
        ], static fn (?string $value): bool => $value !== null));
    }

    private static function okp(?string $kid): ClientJwk
    {
        return ClientJwk::fromArray(array_filter([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => Base64Url::encode(random_bytes(32)),
            'kid' => $kid,
        ], static fn (?string $value): bool => $value !== null));
    }
}
