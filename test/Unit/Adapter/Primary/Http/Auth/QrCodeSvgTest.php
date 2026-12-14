<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Auth\QrCodeSvg;
use DOMDocument;
use PHPUnit\Framework\TestCase;

/**
 * The QR code is printed into a page whose policy allows no inline style, so it must
 * carry none, and it is dark on light whatever the page's colour scheme (#434): the symbol
 * ISO/IEC 18004 defines, which every authenticator app reads.
 */
final class QrCodeSvgTest extends TestCase
{
    private const string URI = 'otpauth://totp/Clavia%3Aada%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

    public function testTheCodeIsDarkOnItsOwnLightGroundInEveryScheme(): void
    {
        $svg = QrCodeSvg::of(self::URI);

        $document = new DOMDocument();
        self::assertTrue($svg !== '' && $document->loadXML($svg));
        $root = $document->documentElement;
        self::assertNotNull($root);
        self::assertSame('svg', $root->localName);
        // The modules take the root's black, the ground is white: nothing follows the page's colours.
        self::assertSame('#000000', $root->getAttribute('fill'));
        $ground = $root->firstElementChild;
        self::assertNotNull($ground);
        self::assertSame('rect', $ground->localName);
        self::assertSame('#ffffff', $ground->getAttribute('fill'));
        self::assertSame('100%', $ground->getAttribute('width'));
        self::assertSame('100%', $ground->getAttribute('height'));
        self::assertGreaterThan(0, $root->getElementsByTagName('path')->length);
        self::assertStringNotContainsString('currentColor', $svg);
    }

    public function testItIsHiddenFromAssistiveTechnologyAndHoldsNoWords(): void
    {
        $svg = QrCodeSvg::of(self::URI);

        $document = new DOMDocument();
        self::assertTrue($svg !== '' && $document->loadXML($svg));
        $root = $document->documentElement;
        self::assertNotNull($root);
        // The page names it, in its own language, on the element around it.
        self::assertSame('true', $root->getAttribute('aria-hidden'));
        self::assertFalse($root->hasAttribute('aria-label'));
        self::assertFalse($root->hasAttribute('role'));
        self::assertSame(0, $root->getElementsByTagName('title')->length);
        self::assertSame(0, $root->getElementsByTagName('text')->length);
    }

    public function testItCarriesNoStyleAndNoScript(): void
    {
        $svg = QrCodeSvg::of(self::URI);

        self::assertStringNotContainsString('style', $svg);
        self::assertStringNotContainsString('<script', $svg);
        self::assertStringNotContainsString('<?xml', $svg);
        // One ground, and the one fill the modules inherit.
        self::assertSame(1, substr_count($svg, '<rect'));
        self::assertSame(2, substr_count($svg, 'fill='));
    }

    public function testTheSeedIsNotWrittenIntoTheMarkup(): void
    {
        self::assertStringNotContainsString('JBSWY3DP', QrCodeSvg::of(self::URI));
    }

    public function testADifferentUriDrawsADifferentCode(): void
    {
        self::assertNotSame(QrCodeSvg::of(self::URI), QrCodeSvg::of(self::URI . 'A'));
        self::assertSame(QrCodeSvg::of(self::URI), QrCodeSvg::of(self::URI));
    }
}
