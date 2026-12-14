<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;
use DOMDocument;
use DOMElement;
use LogicException;

/**
 * A QR code as inline SVG markup, for the enrollment page.
 *
 * The auth origin runs no script, so the code is drawn here and embedded as markup —
 * which the page's `default-src 'none'` allows: inline SVG is neither a script nor a
 * style. The library's output is rewritten through the DOM rather than with patterns:
 * the XML declaration and every colour go, then the code is drawn **dark on light in every
 * colour scheme** (black modules on a white ground of its own, presentation attributes only),
 * because that is the symbol ISO/IEC 18004 defines and some authenticator apps read no other;
 * a dark page's light-on-dark code was one they could not scan (#434). The quiet zone is the
 * four modules the standard asks for. No `style` attribute is ever produced.
 *
 * The image is decorative to assistive technology (`aria-hidden`): the page names it, in its
 * own language, on the element around it (`mfa.set_up.qr_label`), and offers the key to type.
 */
final class QrCodeSvg
{
    private const int SIZE = 240;

    /** The quiet zone around the symbol, in modules (ISO/IEC 18004). */
    private const int MARGIN = 4;

    private const string DARK = '#000000';

    private const string LIGHT = '#ffffff';

    private function __construct()
    {
    }

    public static function of(#[\SensitiveParameter] string $data): string
    {
        $svg = new Writer(new ImageRenderer(new RendererStyle(self::SIZE, self::MARGIN), new SvgImageBackEnd()))
            ->writeString($data);

        $document = new DOMDocument();
        if ($svg === '' || ! $document->loadXML($svg, LIBXML_NONET)) {
            throw new LogicException('The QR code library produced SVG that does not parse.');
        }
        $root = $document->documentElement ?? throw new LogicException('The QR code SVG has no root.');

        // Copied out first: a live node list skips entries when one is removed under it.
        /** @var list<DOMElement> $backgrounds */
        $backgrounds = iterator_to_array($root->getElementsByTagName('rect'), false);
        foreach ($backgrounds as $background) {
            $background->parentNode?->removeChild($background);
        }
        /** @var list<DOMElement> $elements */
        $elements = iterator_to_array($root->getElementsByTagName('*'), false);
        foreach ($elements as $element) {
            $element->removeAttribute('fill');
            $element->removeAttribute('style');
        }
        // The light ground first, under the modules, which take the root's dark fill.
        $ground = $document->createElementNS('http://www.w3.org/2000/svg', 'rect');
        $ground->setAttribute('width', '100%');
        $ground->setAttribute('height', '100%');
        $ground->setAttribute('fill', self::LIGHT);
        $root->insertBefore($ground, $root->firstChild);
        $root->setAttribute('fill', self::DARK);
        $root->setAttribute('aria-hidden', 'true');
        $root->setAttribute('focusable', 'false');

        $markup = $document->saveXML($root);

        return $markup === false ? throw new LogicException('The QR code SVG cannot be serialised.') : $markup;
    }
}
