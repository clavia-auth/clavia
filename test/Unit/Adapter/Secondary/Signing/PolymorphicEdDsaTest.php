<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing;

use Clavia\Adapter\Secondary\Signing\Jose\PolymorphicEdDsa;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\Ed25519;
use LogicException;
use PHPUnit\Framework\TestCase;

/**
 * `EdDSA`, kept for verifying over the library's `Ed25519` (docs/design/dpop.md §12.4): the same
 * signature under another name, and nothing signed with it.
 */
final class PolymorphicEdDsaTest extends TestCase
{
    public function testItVerifiesAnEd25519SignatureUnderTheEdDsaName(): void
    {
        $key = new JWKFactory()->okp('Ed25519');
        $signature = new Ed25519()->sign($key, 'input');
        $algorithm = new PolymorphicEdDsa();

        self::assertSame('EdDSA', $algorithm->name());
        self::assertSame(['OKP'], $algorithm->allowedKeyTypes());
        self::assertTrue($algorithm->verify($key->toPublic(), 'input', $signature));
        self::assertFalse($algorithm->verify($key->toPublic(), 'other input', $signature));
        self::assertFalse($algorithm->verify(new JWKFactory()->okp('Ed25519')->toPublic(), 'input', $signature));
    }

    public function testItNeverSigns(): void
    {
        $this->expectException(LogicException::class);

        new PolymorphicEdDsa()->sign(new JWKFactory()->okp('Ed25519'), 'input');
    }
}
