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
 * The two colour schemes of the sign-in pages, with the colours an application's accent is read against
 * there: the card's ground and the pages' own link colour (`--surface` and `--link` in `auth.css`, which
 * must keep the same values).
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

    /** The pages' own link colour, readable on the card (8.1:1 in light, 10.4:1 in dark). */
    public function link(): string
    {
        return match ($this) {
            self::Light => '#1e5a3f',
            self::Dark => '#8fd9b3',
        };
    }
}
