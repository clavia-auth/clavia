<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

/**
 * WCAG 2.2's contrast between two sRGB colours written `#rrggbb`: the relative luminance of each, and the
 * ratio of the lighter to the darker, from 1 to 21. What every colour an operator chooses for the sign-in pages
 * is held to.
 */
final class Contrast
{
    /** WCAG 2.2 AA's contrast for text of a normal size (success criterion 1.4.3). */
    public const float TEXT = 4.5;

    private function __construct()
    {
    }

    /** The contrast ratio of two colours, whichever is lighter. */
    public static function ratio(string $one, string $other): float
    {
        $lighter = max(self::luminance($one), self::luminance($other));
        $darker = min(self::luminance($one), self::luminance($other));

        return ($lighter + 0.05) / ($darker + 0.05);
    }

    /** WCAG 2.2's relative luminance of an sRGB colour. */
    private static function luminance(string $hex): float
    {
        $channel = static function (string $pair): float {
            $value = (float) hexdec($pair) / 255.0;

            return $value <= 0.04045 ? $value / 12.92 : ((($value + 0.055) / 1.055) ** 2.4);
        };

        return 0.2126 * $channel(substr($hex, 1, 2))
            + 0.7152 * $channel(substr($hex, 3, 2))
            + 0.0722 * $channel(substr($hex, 5, 2));
    }
}
