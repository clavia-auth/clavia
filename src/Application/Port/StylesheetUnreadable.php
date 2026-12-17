<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use RuntimeException;

/** A stylesheet the parser could not read: where, never what it read there. */
final class StylesheetUnreadable extends RuntimeException
{
    /** @param positive-int $at The line it could not read. */
    public function __construct(public readonly int $at)
    {
        parent::__construct('The stylesheet cannot be read here: a block left open, a rule not closed, nesting.');
    }
}
