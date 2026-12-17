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
 * A tenant's stylesheet as Clavia serves it (docs/design/multi-tenancy-organisations.md §2, *Custom CSS*, §7 rule 2):
 * written out again from its parse, held to {@see CustomCssPolicy}, never the text sent. Served inside its own
 * cascade layer, `tenant`, after the one that keeps Clavia's warnings visible.
 */
final readonly class CustomCss
{
    /**
     * @param non-empty-string $version The first sixteen hexadecimal digits of the text's SHA-256: what the pages
     *                                  name it by.
     */
    private function __construct(public string $text, public string $version)
    {
    }

    /** The parse's text, once the policy found nothing to refuse in it. */
    public static function fromParse(ParsedStylesheet $stylesheet): self
    {
        if (CustomCssPolicy::refusalsIn($stylesheet) !== []) {
            throw new \LogicException('A stylesheet the policy refuses is never kept.');
        }

        return self::restore($stylesheet->rendered);
    }

    /** As kept, read back. */
    public static function restore(string $text): self
    {
        return new self($text, substr(hash('sha256', $text), 0, 16));
    }
}
