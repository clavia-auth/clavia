<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Tenancy;

use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class TenantSlugTest extends TestCase
{
    public function testADnsLabelIsASlug(): void
    {
        foreach (['acme', 'acme-reports', 'a1b', '123', str_repeat('a', 40)] as $value) {
            self::assertSame($value, TenantSlug::fromString($value)->value);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function notSlugs(): iterable
    {
        yield 'too short' => ['ab'];
        yield 'too long' => [str_repeat('a', 41)];
        yield 'upper case' => ['Acme'];
        yield 'a leading hyphen' => ['-acme'];
        yield 'a trailing hyphen' => ['acme-'];
        yield 'a dot' => ['acme.reports'];
        yield 'an internationalised label' => ['xn--acme-9ta'];
        yield 'hyphens in third and fourth place' => ['ab--cd'];
        yield 'an underscore' => ['acme_reports'];
        yield 'a trailing newline' => ["acme\n"];
        yield 'empty' => [''];
        yield 'reserved: auth' => ['auth'];
        yield 'reserved: management' => ['management'];
        yield 'reserved: www' => ['www'];
        yield 'reserved: system' => ['system'];
    }

    #[DataProvider('notSlugs')]
    public function testAnythingElseIsRefused(string $value): void
    {
        $this->expectException(InvalidValue::class);
        TenantSlug::fromString($value);
    }

    public function testANameIsPrintableAndBounded(): void
    {
        self::assertSame('Acme Reports', TenantName::fromString('Acme Reports')->value);
        self::assertSame(str_repeat('é', 100), TenantName::fromString(str_repeat('é', 100))->value);
        $accepted = [];
        foreach (['', '   ', str_repeat('a', 101), "Acme\u{0007}", "Acme\u{202E}", "\xff"] as $index => $refused) {
            try {
                TenantName::fromString($refused);
                $accepted[] = $index;
            } catch (InvalidValue) {
            }
        }
        self::assertSame([], $accepted, 'Empty, blank, too long, a control, a format character, not UTF-8.');
    }
}
