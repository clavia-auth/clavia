<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Shared\InvalidValue;

/**
 * The colour behind the card of the sign-in pages in one colour scheme (`--ground` in `auth.css`): six
 * hexadecimal digits, kept in lower case, nothing else, since it is written into a stylesheet. Refused unless the
 * pages' text keeps WCAG's 4.5:1 on it in that scheme, so a tenant's look never makes what sits on the page, the
 * language and colour choices, unreadable (docs/design/multi-tenancy-organisations.md §2, *Branding*).
 */
final readonly class PageBackground
{
    /** @param non-empty-string $hex */
    private function __construct(public string $hex, public ColorScheme $scheme)
    {
    }

    /**
     * @throws InvalidValue For anything but `#` and six hexadecimal digits, or a colour the pages' text does not read
     *                      on in that scheme.
     */
    public static function fromString(string $value, ColorScheme $scheme): self
    {
        if (preg_match('/^#[0-9A-Fa-f]{6}$/D', $value) !== 1) {
            throw new InvalidValue('A page background is # and six hexadecimal digits, such as #f7f4ee.');
        }
        /** @var non-empty-string $hex Seven characters, checked above. */
        $hex = strtolower($value);
        if (Contrast::ratio($hex, $scheme->ink()) < Contrast::TEXT) {
            throw new InvalidValue($scheme === ColorScheme::Light
                ? "A light page background keeps the pages' dark text readable: a contrast of 4.5:1 at least."
                : "A dark page background keeps the pages' light text readable: a contrast of 4.5:1 at least.");
        }

        return new self($hex, $scheme);
    }

    public function equals(self $other): bool
    {
        return $this->hex === $other->hex && $this->scheme === $other->scheme;
    }
}
