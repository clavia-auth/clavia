<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Shared\HtmlPage;
use Clavia\Adapter\Primary\Http\Shared\PageRenderer;
use Clavia\Adapter\Primary\Http\Shared\RequestCookies;
use Clavia\Adapter\Primary\Http\Shared\SetCookie;
use Clavia\Application\Authentication\SignIn\SignInRequestExpired;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Shared\Language;
use Clavia\Domain\Shared\SecretGenerator;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Turns the auth surface's decisions into responses: its pages and its redirects.
 *
 * A page is rendered by {@see PageRenderer} (layout, headers, per-page CSP) with the
 * browser's CSRF token added: the token belongs to the browser, so one already held is
 * reused, and only a browser without one gets a fresh value. Minting one per render
 * would make a prefetch, a second tab or the back button invalidate the form the person
 * is looking at.
 */
final readonly class AuthPageResponder
{
    public function __construct(
        private PageRenderer $pages,
        private ResponseFactoryInterface $responses,
        private SecretGenerator $secrets,
        private AuthCookies $cookies,
        private CurrentHosts $tenant,
    ) {
    }

    /** The language this request's pages are in, and so the mail a person causes from them. */
    public function language(ServerRequestInterface $request): Language
    {
        return $this->pages->language($request);
    }

    /**
     * @param list<SetCookie> $cookies Set along with the page, after the CSRF cookie.
     */
    public function page(ServerRequestInterface $request, HtmlPage $page, array $cookies = []): ResponseInterface
    {
        $held = RequestCookies::all($request, AuthCookies::CSRF);
        $csrfToken = $held[0] ?? $this->secrets->token();

        $response = $this->pages
            ->render($request, $page, ['csrfToken' => $csrfToken])
            ->withAddedHeader('Set-Cookie', $this->cookies->csrf($csrfToken)->toString());
        foreach ($cookies as $cookie) {
            $response = $response->withAddedHeader('Set-Cookie', $cookie->toString());
        }

        // A second cookie of the same name lives at another path: stop the browser
        // sending a value that can never match.
        return count($held) > 1
            ? $response->withAddedHeader('Set-Cookie', $this->cookies->expireStrayCsrf()->toString())
            : $response;
    }

    /**
     * The answer to a sign-in whose held request is gone (#218, #219): a `303` to where its application
     * starts a sign-in, with `iss` (OpenID Connect Core 1.0 §4), when the application registered one, so
     * that it starts a new request; otherwise the page saying the sign-in expired. The address is the
     * operator's registration, never anything the request carried.
     *
     * @param list<SetCookie> $cookies
     */
    public function expired(
        ServerRequestInterface $request,
        SignInRequestExpired $expired,
        array $cookies = [],
    ): ResponseInterface {
        return $expired->restartAt === null
            ? $this->page($request, LoginPages::expired(), $cookies)
            : $this->redirect($expired->restartAt->forIssuer($this->tenant->hosts()->issuer), $cookies);
    }

    /**
     * A `303 See Other` within this server or to a validated destination, with cookies.
     *
     * @param list<SetCookie> $cookies
     */
    public function redirect(string $location, array $cookies = []): ResponseInterface
    {
        $response = $this->responses->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
            ->withHeader('Location', $location)
            ->withHeader('Cache-Control', 'no-store');

        foreach ($cookies as $cookie) {
            $response = $response->withAddedHeader('Set-Cookie', $cookie->toString());
        }

        return $response;
    }
}
