<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

/** One construct of a stylesheet, where it is: what the policy decides on, never the text around it. */
final readonly class StylesheetFeature
{
    /**
     * @param non-empty-string $name    In lower case.
     * @param positive-int     $line
     * @param string           $prelude What the feature holds, as the parser read it: an at-rule's prelude
     *                                  (`(max-width: 420px)`, a keyframes' name), a word, a string's content, a
     *                                  selector; empty for a function or an `!important`.
     */
    public function __construct(
        public StylesheetFeatureKind $kind,
        public string $name,
        public int $line,
        public string $prelude = '',
    ) {
    }
}
