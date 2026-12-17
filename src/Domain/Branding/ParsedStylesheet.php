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
 * A stylesheet as a parser read it: the text it writes out again from its parse, and every construct the policy
 * judges. The text is the parse's, never what was sent: what the parser did not understand is not in it.
 */
final readonly class ParsedStylesheet
{
    /** @param list<StylesheetFeature> $features */
    public function __construct(public string $rendered, public array $features)
    {
    }
}
