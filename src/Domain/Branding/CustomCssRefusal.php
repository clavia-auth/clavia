<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

/** What a tenant's stylesheet was refused for, and on which line: the construct, never the text around it. */
final readonly class CustomCssRefusal
{
    /** @param positive-int $line */
    public function __construct(public int $line, public string $reason)
    {
    }
}
