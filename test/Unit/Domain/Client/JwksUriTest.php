<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Client;

use Clavia\Domain\Client\JwksUri;
use Clavia\Domain\Shared\InvalidValue;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Where a client publishes its public keys (RFC 7591 §2 `jwks_uri`).
 */
final class JwksUriTest extends TestCase
{
    public function testItIsKeptByteForByte(): void
    {
        self::assertSame(
            'https://Keys.example/.well-known/jwks.json?v=2',
            JwksUri::fromString('https://Keys.example/.well-known/jwks.json?v=2')->uri->value,
        );
    }

    #[DataProvider('refused')]
    public function testOnlyAnHttpsUrlWithoutAFragmentIsTaken(string $value): void
    {
        $this->expectException(InvalidValue::class);

        JwksUri::fromString($value);
    }

    /** @return iterable<string, array{string}> */
    public static function refused(): iterable
    {
        // A key set read in clear could be swapped on the way.
        yield 'http' => ['http://keys.example/jwks.json'];
        yield 'a fragment' => ['https://keys.example/jwks.json#keys'];
        yield 'relative' => ['/jwks.json'];
        yield 'empty' => [''];
    }
}
