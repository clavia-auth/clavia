<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use Clavia\Application\Authentication\Branding\DescribeBranding;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientLogo;
use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Shared\InvalidValue;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\Response\EmptyResponse;
use Laminas\Diactoros\Response\TextResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * The files the sign-in pages name for their look, served from this origin so the pages' policy holds as it is
 * (`img-src 'self'`, no inline style). Public: they show what any sign-in page shows.
 *
 * - `GET /auth/branding/{client_id}/logo` and `…/style.css` (#25): an application's;
 * - `GET /auth/branding/tenant-logo` and `/auth/branding/tenant.css` (docs/design/multi-tenancy-organisations.md
 *   §2, *Branding*): the tenant's the host names, linked before an application's, so the application's colours win;
 * - `GET /auth/branding/organizations/{organization_id}/logo` and `…/style.css`: an organisation's of that tenant,
 *   linked last.
 *
 * A logo goes out with the media type its content was recognised as, `nosniff`, and a policy of its own that
 * allows nothing, so it is only ever an image. A stylesheet is custom properties built from colours already checked
 * to be six hexadecimal digits: the button's colours and the links' colour per scheme (`light-dark()`, #414), which
 * is the accent only where it reads as text on that scheme's card; and, the tenant's, the page background per
 * scheme. Anything unknown, or a file the level does not set, is a bare `404`.
 */
final readonly class BrandingHandler implements RequestHandlerInterface
{
    private const array HEADERS = [
        'X-Content-Type-Options' => 'nosniff',
        'Content-Security-Policy' => "default-src 'none'; sandbox",
        'Cross-Origin-Resource-Policy' => 'same-origin',
    ];

    public function __construct(private DescribeBranding $describe)
    {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        /** @var mixed $file */
        $file = $request->getAttribute('file');
        if ($file === 'tenant-logo') {
            return self::logo($this->describe->tenantLogo());
        }
        if ($file === 'tenant.css') {
            return self::style($this->describe->tenant());
        }
        if ($file === 'tenant-custom.css') {
            return self::custom($this->describe->tenantCss());
        }
        /** @var mixed $organization */
        $organization = $request->getAttribute('organization_id');
        if ($organization !== null) {
            try {
                $id = OrganizationId::fromString(is_string($organization) ? $organization : '');
            } catch (InvalidValue) {
                return self::notFound();
            }

            return $file === 'logo'
                ? self::logo($this->describe->organizationLogo($id))
                : self::style($this->describe->organization($id));
        }
        /** @var mixed $raw */
        $raw = $request->getAttribute('client_id');
        try {
            // The page wrote it percent-encoded (BrandingChoice::view()); the router hands it over as sent.
            $clientId = ClientId::fromString(is_string($raw) ? rawurldecode($raw) : '');
        } catch (InvalidValue) {
            return self::notFound();
        }

        return $file === 'logo'
            ? self::logo($this->describe->logo($clientId))
            : self::stylesheet(self::accent(($this->describe)($clientId)?->accentColor));
    }

    private static function logo(ClientLogo|Logo|null $logo): ResponseInterface
    {
        if ($logo === null) {
            return self::notFound();
        }
        $response = (new Response())->withHeader('Content-Type', $logo->mediaType);
        $response->getBody()->write($logo->content);
        foreach (self::HEADERS as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $response;
    }

    private static function style(Branding $branding): ResponseInterface
    {
        $declarations = self::accent($branding->accentColor);
        if ($branding->lightBackground !== null || $branding->darkBackground !== null) {
            $declarations[] = sprintf(
                '--ground: light-dark(%s, %s);',
                $branding->lightBackground->hex ?? ColorScheme::Light->ground(),
                $branding->darkBackground->hex ?? ColorScheme::Dark->ground(),
            );
        }

        return self::stylesheet($declarations);
    }

    /**
     * The declarations an accent colour makes: the button's colours, and the links' (`--accent-link`, which the
     * links and the "on" status read).
     *
     * @return list<string>
     */
    private static function accent(?AccentColor $color): array
    {
        return $color === null ? [] : [
            sprintf('--accent: %s;', $color->hex),
            sprintf('--accent-hover: color-mix(in srgb, %s 85%%, #000);', $color->hex),
            sprintf('--accent-text: %s;', $color->textColor()),
            sprintf(
                '--accent-link: light-dark(%s, %s);',
                $color->linkColor(ColorScheme::Light),
                $color->linkColor(ColorScheme::Dark),
            ),
            '--link: var(--accent-link);',
        ];
    }

    /**
     * A level's custom properties, in the cascade layer `auth.css` declares for them (`clavia-branding`): over
     * Clavia's own, under the tenant's stylesheet.
     *
     * @param list<string> $declarations
     */
    private static function stylesheet(array $declarations): ResponseInterface
    {
        if ($declarations === []) {
            return self::notFound();
        }

        return self::css("@layer clavia-branding {\n  :root {\n    " . implode("\n    ", $declarations) . "\n  }\n}\n");
    }

    /**
     * The tenant's own stylesheet, as Clavia wrote it out from its parse, in its layer, `tenant`: the last for normal
     * declarations, so it styles over Clavia's; after `clavia-protected`, whose important declarations it cannot undo.
     */
    private static function custom(?CustomCss $css): ResponseInterface
    {
        return $css === null ? self::notFound() : self::css("@layer tenant {\n" . $css->text . "\n}\n");
    }

    private static function css(string $text): ResponseInterface
    {
        return new TextResponse(
            $text,
            StatusCodeInterface::STATUS_OK,
            self::HEADERS + ['Content-Type' => 'text/css; charset=utf-8'],
        );
    }

    private static function notFound(): ResponseInterface
    {
        return new EmptyResponse(StatusCodeInterface::STATUS_NOT_FOUND, self::HEADERS);
    }
}
