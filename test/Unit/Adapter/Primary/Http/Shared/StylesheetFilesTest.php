<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Http\Shared;

use PHPUnit\Framework\TestCase;

/**
 * What the sign-in pages' stylesheet loads (#408): only files of its own folder, every one shipped, and its
 * typefaces as WOFF2 with their licence beside them. The pages' policy is `font-src 'self'`, so a font named
 * from anywhere else would simply not load.
 */
final class StylesheetFilesTest extends TestCase
{
    private const string STATIC = '/public/auth/static';

    public function testEveryFileTheStylesheetNamesIsShippedBesideIt(): void
    {
        $urls = self::urls();

        self::assertNotSame([], $urls);
        foreach ($urls as $url) {
            self::assertMatchesRegularExpression('~^[a-z0-9/-]+\.[a-z0-9]+$~D', $url, 'a relative path, nothing more');
            self::assertFileExists(self::root() . '/' . $url, $url);
        }
    }

    public function testItsTypefacesAreWoff2WithTheirLicence(): void
    {
        $fonts = array_values(
            array_filter(self::urls(), static fn (string $url): bool => str_starts_with($url, 'fonts/')),
        );

        self::assertCount(3, $fonts, 'Inter in Latin and Latin Extended, JetBrains Mono in Latin');
        foreach ($fonts as $font) {
            self::assertStringEndsWith('.woff2', $font);
            self::assertSame('wOF2', (string) file_get_contents(self::root() . '/' . $font, length: 4), $font);
        }
        foreach (['OFL-Inter.txt', 'OFL-JetBrainsMono.txt'] as $licence) {
            self::assertStringContainsString(
                'SIL OPEN FONT LICENSE Version 1.1',
                (string) file_get_contents(self::root() . '/fonts/' . $licence),
                $licence,
            );
        }
    }

    /** @return list<string> */
    private static function urls(): array
    {
        $css = (string) file_get_contents(self::root() . '/auth.css');
        preg_match_all('~url\(\s*"?([^")]+)"?\s*\)~', $css, $matches);

        return array_values(array_unique($matches[1]));
    }

    private static function root(): string
    {
        return dirname(__DIR__, 6) . self::STATIC;
    }
}
