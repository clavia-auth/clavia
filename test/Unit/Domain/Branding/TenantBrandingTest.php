<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Branding;

use Clavia\Domain\Branding\BrandingLevel;
use Clavia\Domain\Branding\BrandName;
use Clavia\Domain\Branding\Contrast;
use Clavia\Domain\Branding\EffectiveBranding;
use Clavia\Domain\Branding\Look;
use Clavia\Domain\Branding\PageBackground;
use Clavia\Domain\Branding\TenantBranding;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Shared\InvalidValue;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** A tenant's look (docs/design/multi-tenancy-organisations.md §2, *Branding*): its values, and the fall-back. */
final class TenantBrandingTest extends TestCase
{
    public function testAPageBackgroundKeepsThePagesTextReadableInItsScheme(): void
    {
        self::assertSame('#f7f4ee', PageBackground::fromString('#F7F4EE', ColorScheme::Light)->hex);
        self::assertSame('#101a14', PageBackground::fromString('#101a14', ColorScheme::Dark)->hex);
        foreach (ColorScheme::cases() as $scheme) {
            self::assertGreaterThanOrEqual(
                Contrast::TEXT,
                Contrast::ratio($scheme->ground(), $scheme->ink()),
                "The pages' own background reads too.",
            );
        }
    }

    /** @return iterable<string, array{string, ColorScheme}> */
    public static function refusedBackgrounds(): iterable
    {
        yield 'dark text on a dark grey' => ['#333333', ColorScheme::Light];
        yield 'light text on a pale one' => ['#f7f4ee', ColorScheme::Dark];
        yield 'mid-grey, unreadable in both' => ['#777777', ColorScheme::Light];
        yield 'not six digits' => ['#fff', ColorScheme::Light];
        yield 'a declaration smuggled in' => ['#ffffff; } body { display: none', ColorScheme::Light];
        yield 'a trailing newline' => ["#ffffff\n", ColorScheme::Light];
    }

    #[DataProvider('refusedBackgrounds')]
    public function testAnyOtherBackgroundIsRefused(string $value, ColorScheme $scheme): void
    {
        $this->expectException(InvalidValue::class);

        PageBackground::fromString($value, $scheme);
    }

    public function testADisplayNameIsOneLine(): void
    {
        self::assertSame('Acme <Corp>', BrandName::fromString('Acme <Corp>')->value);
        foreach (['', '   ', "Acme\nCorp", str_repeat('a', 256), "\xff"] as $value) {
            $refused = false;
            try {
                BrandName::fromString($value);
            } catch (InvalidValue) {
                $refused = true;
            }
            self::assertTrue($refused, var_export($value, true) . ' is no name.');
        }
    }

    public function testTheStylesheetIsNamedByItsColoursAndOnlyWhenThereAreAny(): void
    {
        $named = TenantBranding::none()->withName(BrandName::fromString('Acme'));
        self::assertNull($named->styleVersion(), 'A name is no colour.');

        $green = $named->withAccentColor(AccentColor::fromString('#0f766e'));
        $warm = $green->withBackground(ColorScheme::Light, PageBackground::fromString('#f7f4ee', ColorScheme::Light));

        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/D', (string) $green->styleVersion());
        self::assertNotSame($green->styleVersion(), $warm->styleVersion());
        self::assertSame($warm->styleVersion(), $warm->withName(null)->styleVersion());
    }

    public function testTheValuesThatMovedAreNamed(): void
    {
        $before = TenantBranding::none()->withName(BrandName::fromString('Acme'));
        $after = $before
            ->withAccentColor(AccentColor::fromString('#0f766e'))
            ->withBackground(ColorScheme::Dark, PageBackground::fromString('#101a14', ColorScheme::Dark));

        self::assertSame(['accent_color', 'page_background'], $after->differences($before));
        self::assertSame([], $after->differences($after));
        self::assertSame(['display_name'], $before->withName(null)->differences($before));
    }

    public function testABackgroundIsForTheSchemeItWasCheckedAgainst(): void
    {
        $this->expectException(\LogicException::class);

        TenantBranding::none()->withBackground(
            ColorScheme::Dark,
            PageBackground::fromString('#f7f4ee', ColorScheme::Light),
        );
    }

    /** Each value falls back on its own, level by level, whatever order the levels are given in. */
    public function testEachValueFallsBackOnItsOwn(): void
    {
        $tenant = new Look(BrandingLevel::Tenant, '', 'Acme', 'aaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbb');
        $colourOnly = new Look(BrandingLevel::Application, 'reports', null, null, '0f766e');
        $logoOnly = new Look(BrandingLevel::Application, 'reports', 'Acme Reports', 'cccccccccccccccc', null);

        $colour = EffectiveBranding::of($colourOnly, $tenant);
        self::assertSame('Acme', $colour->name);
        self::assertNull($colour->applicationName);
        self::assertSame($tenant, $colour->logo);
        self::assertSame([$tenant, $colourOnly], $colour->stylesheets, "The application's last: it wins.");

        $logo = EffectiveBranding::of($tenant, $logoOnly);
        self::assertSame('Acme Reports', $logo->name);
        self::assertSame('Acme Reports', $logo->applicationName);
        self::assertSame($logoOnly, $logo->logo);
        self::assertSame([$tenant], $logo->stylesheets);

        self::assertTrue(EffectiveBranding::of(Look::ofTenant(TenantBranding::none()))->isClavias());
        self::assertFalse($colour->isClavias());
    }
}
