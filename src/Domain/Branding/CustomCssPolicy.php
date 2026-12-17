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
 * What is kept is the parser's text, so what is judged must be what is served: a control character a browser and the
 * parser could read apart (a carriage return, a form feed, a NUL) is refused before parsing, an at-rule's prelude
 * holds only what a condition or a name needs (no quote, brace, semicolon or comment), and the text written out is
 * parsed again and must read the same ({@see self::readsTheSame()}).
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

    /** A media or supports condition, a keyframes' name: letters, digits, spaces and a condition's punctuation. */
    private const string PRELUDE = '/^[A-Za-z0-9 \t\n(),:.<>=%+\-_\/]*$/D';

    private const string KEYFRAMES_NAME = '/^-?[A-Za-z_][A-Za-z0-9_-]*$/D';

    /** A value's plain word: an identifier (a custom property's name included), or one of `calc()`'s operators. */
    private const string WORD = '/^(?:-{0,2}[A-Za-z_][A-Za-z0-9_-]*|[-+*\/])$/D';

    /** What a string or a selector never holds: a block, a statement's end, an at-rule, a comment, a control. */
    private const string BREAKOUT = '/[{};@\x00-\x1F\x7F]|\/\*|\*\//';

    /**
     * What is refused before the text is parsed (its lines ending with LF, as {@see self::lines()} makes them): its
     * size, every backslash, and every control character but a tab.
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
            if (preg_match('/[\x00-\x08\x0B-\x1F\x7F]/', $line) === 1) {
                $refusals[] = new CustomCssRefusal($index + 1, 'A control character is not allowed.');
            }
            // A unicode range is a token of its own to a browser, and nothing allowed needs one.
            if (stripos($line, 'u+') !== false) {
                $refusals[] = new CustomCssRefusal($index + 1, 'A unicode range (U+) is not allowed.');
            }
        }

        return $refusals;
    }

    /** The text with every line ending in LF: a CRLF is one line ending, not a control character to refuse. */
    public static function lines(string $css): string
    {
        return str_replace("\r\n", "\n", $css);
    }

    /**
     * Whether the text written out, parsed again (`$written`), is what is served and passes as well: it writes out the
     * same text again, and holds nothing the allowlist refuses. What is served is then what was judged.
     */
    public static function readsTheSame(ParsedStylesheet $judged, ParsedStylesheet $written): bool
    {
        return $written->rendered === $judged->rendered && self::refusalsIn($written) === [];
    }

    /** @return list<CustomCssRefusal> What the parse holds that the allowlist does not. */
    public static function refusalsIn(ParsedStylesheet $stylesheet): array
    {
        $refusals = [];
        foreach ($stylesheet->features as $feature) {
            $reason = match ($feature->kind) {
                StylesheetFeatureKind::AtRule => self::atRule($feature),
                StylesheetFeatureKind::Function => in_array($feature->name, self::FUNCTIONS, true)
                    ? null
                    : sprintf('The function %s() is not allowed.', $feature->name),
                StylesheetFeatureKind::Important => sprintf('!important is not allowed (on %s).', $feature->name),
                StylesheetFeatureKind::Word => preg_match(self::WORD, $feature->prelude) === 1
                    ? null
                    : 'A value holds a word that is neither a name nor an operator.',
                StylesheetFeatureKind::Text => preg_match(self::BREAKOUT, $feature->prelude) === 1
                    ? 'A string holds a brace, a semicolon, an @ or a comment.'
                    : null,
                StylesheetFeatureKind::Selector => preg_match(self::BREAKOUT, $feature->prelude) === 1
                    ? 'A selector holds a brace, a semicolon, an @ or a comment.'
                    : null,
            };
            if ($reason !== null) {
                $refusals[] = new CustomCssRefusal($feature->line, $reason);
            }
        }

        return $refusals;
    }

    private static function atRule(StylesheetFeature $feature): ?string
    {
        if (! in_array($feature->name, self::AT_RULES, true)) {
            return sprintf('The at-rule @%s is not allowed.', $feature->name);
        }
        $prelude = trim($feature->prelude);
        $allowed = $feature->name === 'keyframes'
            ? preg_match(self::KEYFRAMES_NAME, $prelude) === 1
            : preg_match(self::PRELUDE, $prelude) === 1
                && ! str_contains($prelude, '/*')
                && ! str_contains($prelude, '*/');

        return $allowed ? null : sprintf("The condition or name of @%s holds what it may not.", $feature->name);
    }
}
