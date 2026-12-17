<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Management\Branding;

use Clavia\Adapter\Secondary\Css\SabberwormStylesheetParser;
use Clavia\Application\Management\Branding\CustomCssRefused;
use Clavia\Application\Management\Branding\SetCustomCss;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\CustomCssRefusal;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Branding\Event\BrandingChanged;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryTenantBrandingRepository;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use ClaviaTest\Support\TestTenancy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A tenant's stylesheet held to the allowlist (docs/design/multi-tenancy-organisations.md §2, *Custom CSS*, §8):
 * the attack corpus refused, each refusal at its line; what is kept, the parse's text. With the real parser: it is
 * the parser's reading that the policy judges, so a double would prove nothing.
 */
final class SetCustomCssTest extends TestCase
{
    private InMemoryTenantBrandingRepository $branding;
    private InMemoryDomainEvents $events;
    private SetCustomCss $use;
    private TenantScope $scope;

    #[\Override]
    protected function setUp(): void
    {
        $this->branding = new InMemoryTenantBrandingRepository();
        $this->events = new InMemoryDomainEvents();
        $this->scope = TestTenancy::scope();
        $this->use = new SetCustomCss(
            $this->branding,
            new SabberwormStylesheetParser(),
            $this->scope,
            $this->events,
            new InMemoryTransactionManager(),
        );
    }

    /** @return iterable<string, array{string, int, string}> The stylesheet, its line refused, what that names. */
    public static function attacks(): iterable
    {
        yield 'url()' => ["a { color: red }\n.x { background: url(https://evil.example/x.png) }", 2, 'url()'];
        yield 'url() as a string' => ['.x { background: url("x") }', 1, 'url()'];
        yield 'url() in a custom property' => ['.x { --img: url(x) }', 1, 'url()'];
        yield 'an escape for url()' => [".x {\n  background: \\75 rl(x);\n}", 2, 'backslash'];
        yield 'an escape in a selector' => ['.\\61 { color: red }', 1, 'backslash'];
        yield 'image-set()' => ['.x { background: image-set("x.png" 1x) }', 1, 'image-set()'];
        yield '-webkit-image-set()' => ['.x { background: -webkit-image-set("x.png" 1x) }', 1, '-webkit-image-set()'];
        yield 'image()' => ['.x { background: image("x.png") }', 1, 'image()'];
        yield 'element()' => ['.x { background: element(chart) }', 1, 'element()'];
        yield 'expression()' => ['.x { width: expression(alert(1)) }', 1, 'expression()'];
        yield 'attr()' => ['.x::before { content: attr(data-secret) }', 1, 'attr()'];
        yield '@import' => ["@import url(x.css);\n.x { color: red }", 1, '@import'];
        yield '@import of a string' => ['@import "x.css";', 1, '@import'];
        yield '@font-face' => ['@font-face { font-family: x; src: url(x.woff2) }', 1, '@font-face'];
        yield '@namespace' => ['@namespace svg url(http://www.w3.org/2000/svg);', 1, '@namespace'];
        yield '@charset' => ['@charset "utf-8";', 1, '@charset'];
        yield '@page' => ['@page { margin: 1cm }', 1, '@page'];
        yield '@layer' => ['@layer clavia-protected { .notice { display: none } }', 1, '@layer'];
        yield 'a comment splitting url(' => ['.x { background: u/**/rl(x) }', 1, 'rl()'];
        yield '!important' => [".x {\n  color: red;\n  display: none !important;\n}", 3, '!important'];
        yield 'an unbalanced block' => ['.x { color: red', 1, 'cannot be read'];
        yield 'a block closed twice' => [".x { color: red }\n}", 2, 'cannot be read'];
        yield 'nesting' => ['.x { & .y { color: red } }', 1, 'cannot be read'];
        yield 'a carriage return alone' => [".x { color: red }\r.y { background: url(x) }", 1, 'control character'];
        yield 'a form feed' => [".x { color: red }\n\f.y { color: blue }", 2, 'control character'];
        yield 'a NUL' => [".x { color: red\0 }", 1, 'control character'];
        yield 'a quote in a prelude' => ['@media "x" { .x { color: red } }', 1, '@media'];
        yield 'a bracket in a supports prelude' => ['@supports (x: y) or [c] { .x { color: red } }', 1, '@supports'];
        yield 'a keyframes name that is no name' => ['@keyframes "spin" { from { opacity: 0 } }', 1, '@keyframes'];
        yield 'a unicode range' => ['.x { --range: U+0025-00FF }', 1, 'unicode range'];
        yield 'a unicode range in lower case' => ['.x { --range: u+0-7f }', 1, 'unicode range'];
        yield 'a brace in a string' => [".x::before {\n  content: \"} .y { color: red }\";\n}", 2, 'string'];
        yield 'an at-rule in a string' => ['.x::before { content: "@import x" }', 1, 'string'];
        yield 'a comment in a string' => ['.x::before { content: "/* x */" }', 1, 'string'];
    }

    #[DataProvider('attacks')]
    public function testTheAttackCorpusIsRefused(string $css, int $line, string $named): void
    {
        try {
            $this->set($css);
            self::fail('Refused.');
        } catch (CustomCssRefused $refused) {
            $at = array_values(array_filter(
                $refused->refusals,
                static fn (CustomCssRefusal $refusal): bool => str_contains($refusal->reason, $named),
            ));
            self::assertNotSame([], $at, 'Named: ' . $named);
            self::assertSame($line, $at[0]->line);
        }
        self::assertNull($this->branding->css(), 'Nothing is kept.');
        self::assertSame([], $this->events->ofType(BrandingChanged::class));
    }

    public function testEveryRefusalIsListedAndNoneRepeatsTheTextAroundIt(): void
    {
        try {
            $this->set(".x { background: url(https://evil.example/secret) }\n.y { width: expression(1) }");
            self::fail('Refused.');
        } catch (CustomCssRefused $refused) {
            self::assertSame([1, 2], array_map(static fn (CustomCssRefusal $r): int => $r->line, $refused->refusals));
            foreach ($refused->refusals as $refusal) {
                self::assertStringNotContainsString('evil', $refusal->reason);
            }
        }
    }

    /** A CRLF is a line ending, not a control character: a stylesheet written on Windows is taken. */
    public function testLinesEndingInCrlfAreTaken(): void
    {
        $kept = $this->set(".x {\r\n  color: red;\r\n}\r\n");

        self::assertStringNotContainsString("\r", $kept->text);
        self::assertStringContainsString('color: red;', $kept->text);
    }

    public function testAStylesheetOverThirtyTwoKilobytesIsRefusedUnread(): void
    {
        $this->expectException(CustomCssRefused::class);

        $this->set(str_repeat('/* padding */', 3000));
    }

    public function testWhatIsKeptIsWrittenOutFromTheParse(): void
    {
        $kept = $this->set(<<<'CSS'
            /* A comment is not kept. */
            .clavia-card { border-radius: 4px; background: linear-gradient(to right, #fff, var(--surface)); }
            @media (max-width: 420px) { .clavia-card { padding: calc(1rem + 2px) } }
            @supports (display: grid) { .clavia-brand { display: grid } }
            @keyframes fade { from { opacity: 0 } to { opacity: 1 } }
            .x::before { content: "it's fine"; color: color-mix(in srgb, rgb(1 2 3) 50%, hsl(120 50% 50%)); }
            CSS);

        self::assertStringNotContainsString('comment', $kept->text);
        self::assertStringContainsString('border-radius: 4px;', $kept->text);
        self::assertStringContainsString('@keyframes fade', $kept->text);
        self::assertSame($kept->text, $this->branding->css()?->text);
        self::assertCount(1, $this->events->ofType(BrandingChanged::class));

        $this->set($kept->text);
        self::assertCount(1, $this->events->ofType(BrandingChanged::class), 'The same stylesheet changes nothing.');
    }

    /** In the system tenant's scope, as a request of its management host runs. */
    private function set(string $css): CustomCss
    {
        return $this->scope->within(TenantIdentity::system(), fn (): CustomCss => ($this->use)($css));
    }
}
