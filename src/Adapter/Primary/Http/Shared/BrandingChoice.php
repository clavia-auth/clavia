<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Shared;

use Clavia\Adapter\Primary\Http\Auth\AuthCookies;
use Clavia\Adapter\Primary\Http\Auth\PasswordlessPages;
use Clavia\Application\Authentication\Branding\DescribeBranding;
use Clavia\Application\Authentication\HeldRequest;
use Clavia\Application\Authentication\HeldRequests;
use Clavia\Application\Authentication\ResolveEndUser;
use Clavia\Domain\Branding\BrandingLevel;
use Clavia\Domain\Branding\EffectiveBranding;
use Clavia\Domain\Branding\Look;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The look of a page: the tenant's (docs/design/multi-tenancy-organisations.md §2, *Branding*), the application's
 * whose authorization request the page serves (#25), and the organisation's the request names, found as its language
 * is ({@see HeldRequests}: the page's `state`, or the second-factor cookie). A page that serves no request, or an
 * application that is gone or that nobody vetted, wears the tenant's look alone; a tenant that set nothing, this
 * server's own.
 *
 * A pending consent is bound to the person it was put to: its application shows to them alone, so a handle
 * that is someone else's gives the same page as one that does not exist.
 *
 * A page names the files on this origin only, versioned by their content, so the pages' policy holds as it is:
 * no inline style, no image from anywhere else.
 */
final readonly class BrandingChoice
{
    public const string PATH = '/auth/branding/';

    /** The tenant's files: one segment, so no client id, which takes two (`{client_id}/logo`), can be one of them. */
    public const string TENANT_STYLE = self::PATH . 'tenant.css';
    public const string TENANT_LOGO = self::PATH . 'tenant-logo';
    public const string TENANT_CUSTOM = self::PATH . 'tenant-custom.css';

    /** An organisation's files, `{organization_id}/logo` and `…/style.css` under it: three segments, a client's two. */
    public const string ORGANIZATIONS = self::PATH . 'organizations/';

    public function __construct(
        private HeldRequests $held,
        private DescribeBranding $describe,
        private ResolveEndUser $resolveEndUser,
        private AuthCookies $cookies,
    ) {
    }

    public function __invoke(ServerRequestInterface $request): EffectiveBranding
    {
        $held = $this->held($request);

        return $this->describe->page($held?->clientId, $held?->organization);
    }

    /**
     * What the layout prints, or null for this server's own look: the name above the heading, the application's
     * name a heading may say, the logo's address, the stylesheets' addresses, the one that wins last, and the
     * tenant's own stylesheet's, linked after them.
     *
     * @return array{name: string|null, application: string|null, logo: string|null, styles: list<string>,
     *     custom: string|null}|null
     */
    public static function view(EffectiveBranding $branding): ?array
    {
        if ($branding->isClavias()) {
            return null;
        }

        return [
            'name' => $branding->name,
            'application' => $branding->applicationName,
            'logo' => $branding->logo === null ? null : self::address($branding->logo, 'logo'),
            'styles' => array_map(
                static fn (Look $look): string => self::address($look, 'style'),
                $branding->stylesheets,
            ),
            'custom' => $branding->customCss === null ? null : self::TENANT_CUSTOM . '?v=' . $branding->customCss,
        ];
    }

    /** The request the page serves, if the person looking may see what it is for. */
    private function held(ServerRequestInterface $request): ?HeldRequest
    {
        $held = ($this->held)(
            RequestParameterReader::queryAndForm($request)->get('state'),
            RequestCookies::first($request, AuthCookies::MFA_CHALLENGE),
            PasswordlessPages::heldChallenge($request),
        );
        if ($held->clientId === null) {
            return null;
        }
        if ($held->askedOf !== null) {
            $viewer = ($this->resolveEndUser)(RequestCookies::first($request, $this->cookies->sessionCookieName));
            if ($viewer === null || ! $viewer->userId->equals($held->askedOf)) {
                return null;
            }
        }

        return $held;
    }

    /** @param 'logo'|'style' $file */
    private static function address(Look $look, string $file): string
    {
        $version = (string) ($file === 'logo' ? $look->logoVersion : $look->styleVersion);
        if ($look->level === BrandingLevel::Tenant) {
            return ($file === 'logo' ? self::TENANT_LOGO : self::TENANT_STYLE) . '?v=' . $version;
        }
        if ($look->level === BrandingLevel::Organization) {
            return self::ORGANIZATIONS . $look->owner . ($file === 'logo' ? '/logo?v=' : '/style.css?v=') . $version;
        }

        return self::PATH . rawurlencode($look->owner) . ($file === 'logo'
            ? '/logo?v=' . (string) $look->logoVersion
            : '/style.css?v=' . (string) $look->styleVersion);
    }
}
