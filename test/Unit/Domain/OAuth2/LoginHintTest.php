<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\OAuth2;

use Clavia\Domain\OAuth2\LoginHint;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * `login_hint` (OpenID Connect Core §3.1.2.1): the address an application suggests, kept only when this
 * server could fill a field with it, and never a reason to refuse a request.
 */
final class LoginHintTest extends TestCase
{
    public function testAnAddressIsKept(): void
    {
        self::assertSame('ada@example.test', LoginHint::fromString('ada@example.test')?->toString());
    }

    public function testSurroundingSpaceIsTrimmed(): void
    {
        self::assertSame('ada@example.test', LoginHint::fromString("  ada@example.test\t")?->toString());
    }

    /** A hint is a hint: what cannot fill the field is dropped, and the request goes on. */
    #[DataProvider('unusable')]
    public function testWhatCannotFillTheFieldIsDropped(?string $value): void
    {
        self::assertNull(LoginHint::fromString($value));
    }

    /** @return iterable<string, array{?string}> */
    public static function unusable(): iterable
    {
        yield 'none' => [null];
        yield 'empty' => [''];
        yield 'space only' => ["  \t "];
        yield 'not an address' => ['ada'];
        // The specification allows other identifiers; these pages have an address field and nothing else.
        yield 'a phone number' => ['+33123456789'];
        yield 'two addresses' => ['ada@example.test bob@example.test'];
        yield 'markup' => ['<script>alert(1)</script>@example.test'];
        yield 'a newline' => ["ada@example.test\nbcc: someone@example.test"];
        yield 'longer than an address may be' => [str_repeat('a', 250) . '@example.test'];
    }

    /** 254 characters is what SMTP carries (RFC 5321 §4.5.3.1.3), and the bound this class keeps. */
    public function testAnAddressAtTheBoundIsKeptAndOneCharacterMoreIsNot(): void
    {
        // A local part of at most 64 characters and labels of at most 63, or it is not an address at all.
        $atTheBound = str_repeat('a', 64) . '@' . str_repeat('b', 63) . '.' . str_repeat('c', 63) . '.'
            . str_repeat('d', 61);
        self::assertSame(254, strlen($atTheBound));

        self::assertSame($atTheBound, LoginHint::fromString($atTheBound)?->toString());
        self::assertNull(LoginHint::fromString($atTheBound . 'd'));
    }

    /** An address is matched as it is everywhere else here: whatever the case either is written in. */
    public function testItNamesTheAddressItHoldsWhateverTheCase(): void
    {
        $hint = LoginHint::fromString('Ada.Lovelace@Example.test');
        self::assertNotNull($hint);

        self::assertTrue($hint->names('ada.lovelace@example.test'));
        self::assertTrue($hint->names('ADA.LOVELACE@EXAMPLE.TEST'));
        self::assertTrue($hint->names(' ada.lovelace@example.test '));
    }

    public function testItDoesNotNameAnybodyElse(): void
    {
        $hint = LoginHint::fromString('ada@example.test');
        self::assertNotNull($hint);

        self::assertFalse($hint->names('bob@example.test'));
        self::assertFalse($hint->names('ada@example.test.evil'));
        self::assertFalse($hint->names('ada@example'));
        self::assertFalse($hint->names(''));
    }
}
