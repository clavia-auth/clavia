<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

/** What a stylesheet's parse reports for {@see CustomCssPolicy} to judge. */
enum StylesheetFeatureKind
{
    /** `@media`, `@import`, `@font-face`…: by its name, without the `@`. */
    case AtRule;
    /** `var()`, `url()`, `image-set()`…: by its name; `url()` is one, however it was written. */
    case Function;
    /** A declaration marked `!important`: by its property. */
    case Important;
}
