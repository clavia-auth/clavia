<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Css;

use Clavia\Application\Port\StylesheetParser;
use Clavia\Application\Port\StylesheetUnreadable;
use Clavia\Domain\Branding\ParsedStylesheet;
use Clavia\Domain\Branding\StylesheetFeature;
use Clavia\Domain\Branding\StylesheetFeatureKind;
use Sabberworm\CSS\CSSList\AtRuleBlockList;
use Sabberworm\CSS\CSSList\CSSList;
use Sabberworm\CSS\CSSList\KeyFrame;
use Sabberworm\CSS\OutputFormat;
use Sabberworm\CSS\Parser;
use Sabberworm\CSS\Parsing\SourceException;
use Sabberworm\CSS\Position\Positionable;
use Sabberworm\CSS\Property\AtRule;
use Sabberworm\CSS\Property\Declaration;
use Sabberworm\CSS\RuleSet\RuleSet;
use Sabberworm\CSS\RuleSet\DeclarationBlock;
use Sabberworm\CSS\Settings;
use Sabberworm\CSS\Value\CSSFunction;
use Sabberworm\CSS\Value\CSSString;
use Sabberworm\CSS\Value\URL;
use Sabberworm\CSS\Value\ValueList;

/**
 * {@see StylesheetParser} on sabberworm/php-css-parser, strict: anything it cannot read is a
 * {@see StylesheetUnreadable}, never a construct skipped. It reports every at-rule (by its name, `@import` and
 * `@namespace` included), every function (`url()` among them, however it was written), and every `!important`,
 * each with its line; and writes the stylesheet out again from its parse, with no comment.
 */
final readonly class SabberwormStylesheetParser implements StylesheetParser
{
    #[\Override]
    public function parse(string $css): ParsedStylesheet
    {
        try {
            $document = new Parser($css, Settings::create()->beStrict())->parse();
        } catch (SourceException $unreadable) {
            throw new StylesheetUnreadable(max(1, $unreadable->getLineNumber() ?? 1));
        }
        $features = [];
        self::list($document, $features);

        $written = $document->render(OutputFormat::createPretty()->setRenderComments(false));

        return new ParsedStylesheet($written, $features);
    }

    /** @param list<StylesheetFeature> $features */
    private static function list(CSSList $list, array &$features): void
    {
        foreach ($list->getContents() as $item) {
            if ($item instanceof AtRule) {
                // Every at-rule the parser knows is positioned: `@import`, `@namespace`, `@charset`, the blocks.
                $line = $item instanceof Positionable ? $item->getLineNumber() : null;
                $features[] = new StylesheetFeature(
                    StylesheetFeatureKind::AtRule,
                    self::name($item->atRuleName()),
                    max(1, $line ?? 1),
                    // The preludes the allowlist may take: a block's (`@media`, `@supports`) and a keyframes' name.
                    $item instanceof AtRuleBlockList || $item instanceof KeyFrame ? $item->atRuleArgs() : '',
                );
            }
            if ($item instanceof CSSList) {
                self::list($item, $features);
            } elseif ($item instanceof DeclarationBlock || $item instanceof RuleSet) {
                if ($item instanceof DeclarationBlock) {
                    foreach ($item->getSelectors() as $selector) {
                        $features[] = new StylesheetFeature(
                            StylesheetFeatureKind::Selector,
                            'selector',
                            max(1, $item->getLineNumber() ?? 1),
                            $selector->render(OutputFormat::create()),
                        );
                    }
                }
                foreach ($item->getDeclarations() as $declaration) {
                    self::declaration($declaration, $features);
                }
            }
        }
    }

    /** @param list<StylesheetFeature> $features */
    private static function declaration(Declaration $declaration, array &$features): void
    {
        if ($declaration->getIsImportant()) {
            $features[] = self::feature(
                StylesheetFeatureKind::Important,
                $declaration->getPropertyName(),
                $declaration->getLineNumber(),
            );
        }
        self::value($declaration->getValue(), $declaration, $features);
    }

    /** @param list<StylesheetFeature> $features */
    private static function value(mixed $value, Declaration $at, array &$features): void
    {
        if ($value instanceof URL) {
            $features[] = self::feature(StylesheetFeatureKind::Function, 'url', $at->getLineNumber());
        } elseif ($value instanceof CSSFunction) {
            $features[] = self::feature(StylesheetFeatureKind::Function, $value->getName(), $at->getLineNumber());
            foreach ($value->getArguments() as $argument) {
                self::value($argument, $at, $features);
            }
        } elseif ($value instanceof ValueList) {
            foreach ($value->getListComponents() as $component) {
                self::value($component, $at, $features);
            }
        } elseif ($value instanceof CSSString) {
            $features[] = new StylesheetFeature(
                StylesheetFeatureKind::Text,
                'string',
                max(1, $at->getLineNumber() ?? 1),
                $value->getString(),
            );
        } elseif (is_string($value)) {
            $features[] = new StylesheetFeature(
                StylesheetFeatureKind::Word,
                'word',
                max(1, $at->getLineNumber() ?? 1),
                $value,
            );
        }
    }

    private static function feature(StylesheetFeatureKind $kind, string $name, ?int $line): StylesheetFeature
    {
        return new StylesheetFeature($kind, self::name($name), max(1, $line ?? 1));
    }

    /** @return non-empty-string */
    private static function name(string $name): string
    {
        $name = strtolower($name);

        return $name === '' ? '?' : $name;
    }
}
