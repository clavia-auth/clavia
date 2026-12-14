<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

use Clavia\Domain\Shared\InvalidValue;

/**
 * An application's accent colour on the sign-in pages: its buttons, links and chosen options
 * (`accent_color`). Six hexadecimal digits, as CSS writes them (`#0f766e`), kept in lower case; nothing
 * else, since the value is written into a stylesheet.
 *
 * The text drawn on it is worked out, not chosen: white or the pages' dark ink, whichever contrasts
 * more (WCAG 2.2, relative luminance and contrast ratio), so a pale brand colour never carries white text.
 * So is the colour of the links drawn on the card, per scheme: the accent where it reads as text there, the
 * pages' own link colour where it does not, so a dark brand colour never makes dark links on a dark card.
 */
final readonly class AccentColor
{
    public const string DARK_TEXT = '#12211a';
    public const string LIGHT_TEXT = '#ffffff';

    /** WCAG 2.2 AA's contrast for text of a normal size (success criterion 1.4.3). */
    public const float TEXT_CONTRAST = 4.5;

    /** @param non-empty-string $hex */
    private function __construct(public string $hex)
    {
    }

    /** @throws InvalidValue For anything but `#` and six hexadecimal digits. */
    public static function fromString(string $value): self
    {
        if (preg_match('/^#[0-9A-Fa-f]{6}$/D', $value) !== 1) {
            throw new InvalidValue('An accent colour is # and six hexadecimal digits, such as #0f766e.');
        }

        /** @var non-empty-string $hex Seven characters, checked above. */
        $hex = strtolower($value);

        return new self($hex);
    }

    /** White or the dark ink, whichever reads better on this colour. */
    public function textColor(): string
    {
        return self::contrast($this->hex, self::LIGHT_TEXT) >= self::contrast($this->hex, self::DARK_TEXT)
            ? self::LIGHT_TEXT
            : self::DARK_TEXT;
    }

    /**
     * The colour of a link, or of the "on" status, on the card in the scheme given: this colour where it
     * reaches 4.5:1 against the card, the pages' own link colour otherwise. Worked out for each scheme on
     * its own, since a colour that reads on a white card can vanish on a dark one, and the reverse: no colour
     * reaches 4.5:1 on both cards (it would need a relative luminance of at most 0.18 for the white one and
     * at least 0.22 for the dark one), so one scheme at least always takes the pages' own link colour.
     */
    public function linkColor(ColorScheme $scheme): string
    {
        return self::contrast($this->hex, $scheme->card()) >= self::TEXT_CONTRAST ? $this->hex : $scheme->link();
    }

    public function equals(self $other): bool
    {
        return $this->hex === $other->hex;
    }

    /** WCAG 2.2's contrast ratio of two sRGB colours, from 1 to 21, whichever is lighter. */
    private static function contrast(string $one, string $other): float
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
