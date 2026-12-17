<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Documentation;

use PHPUnit\Framework\TestCase;

/**
 * The stylesheet's contract (docs/design/multi-tenancy-organisations.md §2, *Custom CSS*): every class and custom
 * property the guide *Branding* lists is public, so each one must be in the pages' markup or their stylesheet. A
 * release that drops one fails here, and says so in its changelog.
 */
final class StylesheetContractTest extends TestCase
{
    public function testEveryNameTheGuideListsIsThere(): void
    {
        $root = dirname(__DIR__, 3);
        $guide = (string) file_get_contents($root . '/docs/guides/branding.md');
        $section = substr($guide, (int) strpos($guide, "### The stylesheet's contract"));
        $section = substr($section, 0, (int) strpos($section, "\n## "));
        preg_match_all('/^- `(clavia-[a-z-]+)`/m', $section, $classes);
        preg_match_all('/`(--[a-z-]+)`/', $section, $properties);
        self::assertCount(5, $classes[1]);
        self::assertGreaterThan(10, count($properties[1]));

        $templates = '';
        $files = glob($root . '/templates/*/*.phtml');
        foreach ($files === false ? [] : $files as $template) {
            $templates .= (string) file_get_contents($template);
        }
        $stylesheet = (string) file_get_contents($root . '/public/auth/static/auth.css');
        foreach ($classes[1] as $class) {
            $named = '/class="[^"]*\b' . preg_quote($class, '/') . '\b/';
            self::assertMatchesRegularExpression($named, $templates, $class);
        }
        foreach ($properties[1] as $property) {
            self::assertStringContainsString($property . ':', $stylesheet, $property . ' is defined.');
        }
    }
}
