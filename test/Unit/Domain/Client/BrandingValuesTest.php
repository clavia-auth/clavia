<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Client;

use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientLogo;
use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Shared\InvalidValue;
use ClaviaTest\Support\TestImages;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** An application's accent colour and logo (#25): only what is safe to put in a stylesheet and an img. */
final class BrandingValuesTest extends TestCase
{
    public function testAColourIsKeptInLowerCase(): void
    {
        self::assertSame('#0f766e', AccentColor::fromString('#0F766E')->hex);
    }

    #[DataProvider('notColours')]
    public function testAnythingElseIsNoColour(string $value): void
    {
        $this->expectException(InvalidValue::class);

        AccentColor::fromString($value);
    }

    /** @return iterable<string, array{string}> */
    public static function notColours(): iterable
    {
        yield 'no hash' => ['0f766e'];
        yield 'three digits' => ['#0f7'];
        yield 'a name' => ['red'];
        yield 'a way out of the stylesheet' => ['#0f766e;}body{'];
        yield 'a trailing newline' => ["#0f766e\n"];
    }

    /** WCAG 2.2 contrast: the text on a colour is whichever of white and dark ink reads better. */
    public function testTheTextOnAColourIsWorkedOut(): void
    {
        self::assertSame(AccentColor::LIGHT_TEXT, AccentColor::fromString('#2d6a4f')->textColor());
        self::assertSame(AccentColor::LIGHT_TEXT, AccentColor::fromString('#000000')->textColor());
        self::assertSame(AccentColor::DARK_TEXT, AccentColor::fromString('#f9e27d')->textColor());
        self::assertSame(AccentColor::DARK_TEXT, AccentColor::fromString('#ffffff')->textColor());
    }

    /**
     * Links and the "on" status are text on the card (#414): the accent where it reaches 4.5:1 against that
     * scheme's card (WCAG 2.2, 1.4.3), the pages' own link colour where it does not, each scheme on its own.
     */
    #[DataProvider('linkColours')]
    public function testTheLinkColourIsWorkedOutPerScheme(string $accent, string $light, string $dark): void
    {
        $color = AccentColor::fromString($accent);

        self::assertSame($light, $color->linkColor(ColorScheme::Light), 'On the white card.');
        self::assertSame($dark, $color->linkColor(ColorScheme::Dark), 'On the dark card.');
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function linkColours(): iterable
    {
        // 14.3:1 on the white card, 1.2:1 on the dark one.
        yield 'a dark colour fails in dark only' => ['#1f2a44', '#1f2a44', ColorScheme::Dark->link()];
        // 1.4:1 on the white card, 11.9:1 on the dark one.
        yield 'a pale colour fails in light only' => ['#ffd166', ColorScheme::Light->link(), '#ffd166'];
        // 3.9:1 and 4.4:1: no colour reaches 4.5:1 on both cards, and a middle one reaches it on neither.
        yield 'a middle colour fails in both' => ['#808080', ColorScheme::Light->link(), ColorScheme::Dark->link()];
        // 4.54:1 on white: the threshold is reached, not merely approached.
        yield 'a colour just over the threshold is kept' => ['#767676', '#767676', ColorScheme::Dark->link()];
    }

    /** Whatever the accent, a link reads on the card in both schemes: never below 4.5:1. */
    public function testALinkAlwaysReadsOnTheCard(): void
    {
        for ($grey = 0; $grey <= 255; $grey += 5) {
            foreach (['%02x%02x%02x', '%02x%02x00', '00%02x%02x', '%02x00%02x'] as $pattern) {
                $color = AccentColor::fromString('#' . sprintf($pattern, $grey, $grey, $grey));
                foreach (ColorScheme::cases() as $scheme) {
                    self::assertGreaterThanOrEqual(
                        AccentColor::TEXT_CONTRAST,
                        self::contrast($color->linkColor($scheme), $scheme->card()),
                        sprintf('%s as a link in the %s scheme.', $color->hex, $scheme->name),
                    );
                }
            }
        }
    }

    /** The pages' own link colours, the fallback, read on their card: 8.1:1 and 10.4:1. */
    public function testThePagesOwnLinkColoursReadOnTheirCard(): void
    {
        $light = ColorScheme::Light;
        $dark = ColorScheme::Dark;

        self::assertEqualsWithDelta(8.11, self::contrast($light->link(), $light->card()), 0.01);
        self::assertEqualsWithDelta(10.45, self::contrast($dark->link(), $dark->card()), 0.01);
    }

    public function testALogoIsRecognisedByItsContent(): void
    {
        $logo = ClientLogo::fromBytes(ClientId::fromString('app'), TestImages::png(64, 32));

        self::assertSame('image/png', $logo->mediaType);
        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/D', $logo->version);
        self::assertNotSame(
            $logo->version,
            ClientLogo::fromBytes(ClientId::fromString('app'), TestImages::png(64, 33))->version,
            'Another image, another version.',
        );
    }

    #[DataProvider('notLogos')]
    public function testAnythingElseIsNoLogo(string $bytes): void
    {
        $this->expectException(InvalidValue::class);

        ClientLogo::fromBytes(ClientId::fromString('app'), $bytes);
    }

    /** @return iterable<string, array{string}> */
    public static function notLogos(): iterable
    {
        yield 'nothing' => [''];
        yield 'an SVG, which can carry script' => [TestImages::svg()];
        yield 'text' => ['GIF89a but not really'];
        yield 'a GIF' => [base64_decode('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7')];
        yield 'smaller than 16 pixels' => [TestImages::png(15, 64)];
        yield 'larger than 1024 pixels' => [TestImages::png(64, 1025)];
        yield 'heavier than 256 KiB' => [TestImages::png() . str_repeat("\0", ClientLogo::MAX_BYTES)];
    }

    /** WCAG 2.2's contrast ratio, computed here apart from the code under test. */
    private static function contrast(string $one, string $other): float
    {
        $luminance = static function (string $hex): float {
            $sum = 0.0;
            foreach ([1 => 0.2126, 3 => 0.7152, 5 => 0.0722] as $offset => $weight) {
                $value = (float) hexdec(substr($hex, $offset, 2)) / 255.0;
                $sum += $weight * ($value <= 0.04045 ? $value / 12.92 : ((($value + 0.055) / 1.055) ** 2.4));
            }

            return $sum;
        };
        $a = $luminance($one);
        $b = $luminance($other);

        return (max($a, $b) + 0.05) / (min($a, $b) + 0.05);
    }
}
