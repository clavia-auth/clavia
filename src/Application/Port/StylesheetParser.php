<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Branding\ParsedStylesheet;

/**
 * Reads a stylesheet into the terms {@see \Clavia\Domain\Branding\CustomCssPolicy} judges (docs/design/
 * multi-tenancy-organisations.md §4): every at-rule, function and `!important` with its line, and the text written
 * out again from the parse. Strict: what it cannot read is refused, never skipped.
 */
interface StylesheetParser
{
    /** @throws StylesheetUnreadable */
    public function parse(string $css): ParsedStylesheet;
}
