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
 * What a tenant's stylesheet may hold (docs/design/multi-tenancy-organisations.md §2, *Custom CSS*, §7 rule 1): an
 * allowlist, so that nothing that loads anything can be written. A denylist (`@import`, `url()`) would miss
 * `image-set()`, `@font-face`'s `src` and escapes such as `\75 rl(`; here every at-rule and every function not
 * named is refused, and so is any backslash, before anything is parsed. `!important` is refused too: the warnings
 * Clavia keeps visible are important declarations of an earlier layer, and a tenant's never compete with them.
 *
 * The page's policy (`style-src 'self'`, `img-src 'self'`, `font-src 'self'`) stands behind it.
 */
final class CustomCssPolicy
{
    /** The longest stylesheet taken, in bytes. */
    public const int MAX_BYTES = 32 * 1024;

    public const array AT_RULES = ['media', 'supports', 'keyframes'];

    public const array FUNCTIONS = [
        'var', 'calc', 'min', 'max', 'clamp', 'rgb', 'rgba', 'hsl', 'hsla', 'color-mix', 'linear-gradient',
        'radial-gradient',
    ];

    private function __construct()
    {
    }

    /**
     * What is refused before the text is parsed: its size, and every backslash.
     *
     * @return list<CustomCssRefusal>
     */
    public static function beforeParsing(string $css): array
    {
        if (strlen($css) > self::MAX_BYTES) {
            return [new CustomCssRefusal(1, 'A stylesheet is at most 32 KiB.')];
        }
        $refusals = [];
        foreach (explode("\n", $css) as $index => $line) {
            if (str_contains($line, '\\')) {
                $refusals[] = new CustomCssRefusal($index + 1, 'A backslash (an escape) is not allowed.');
            }
        }

        return $refusals;
    }

    /** @return list<CustomCssRefusal> What the parse holds that the allowlist does not. */
    public static function refusalsIn(ParsedStylesheet $stylesheet): array
    {
        $refusals = [];
        foreach ($stylesheet->features as $feature) {
            $reason = match ($feature->kind) {
                StylesheetFeatureKind::AtRule => in_array($feature->name, self::AT_RULES, true)
                    ? null
                    : sprintf('The at-rule @%s is not allowed.', $feature->name),
                StylesheetFeatureKind::Function => in_array($feature->name, self::FUNCTIONS, true)
                    ? null
                    : sprintf('The function %s() is not allowed.', $feature->name),
                StylesheetFeatureKind::Important => sprintf('!important is not allowed (on %s).', $feature->name),
            };
            if ($reason !== null) {
                $refusals[] = new CustomCssRefusal($feature->line, $reason);
            }
        }

        return $refusals;
    }
}
