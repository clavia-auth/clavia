<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

/**
 * The two colour schemes of the sign-in pages, with the colours an operator's choices are read against there:
 * the card's ground and the pages' own link colour for an accent, the pages' ink for a page background
 * (`--surface`, `--link`, `--ink` and `--ground` in `auth.css`, which must keep the same values).
 */
enum ColorScheme
{
    case Light;
    case Dark;

    /** The card every link and status of a page is drawn on. */
    public function card(): string
    {
        return match ($this) {
            self::Light => '#ffffff',
            self::Dark => '#141d19',
        };
    }

    /** The pages' text, which a page background must keep readable. */
    public function ink(): string
    {
        return match ($this) {
            self::Light => '#0f1a15',
            self::Dark => '#e8efeb',
        };
    }

    /** The pages' own background, behind the card, where an operator sets none. */
    public function ground(): string
    {
        return match ($this) {
            self::Light => '#f4f6f4',
            self::Dark => '#0d1411',
        };
    }

    /** The pages' own link colour, readable on the card (8.1:1 in light, 10.4:1 in dark). */
    public function link(): string
    {
        return match ($this) {
            self::Light => '#1e5a3f',
            self::Dark => '#8fd9b3',
        };
    }
}
