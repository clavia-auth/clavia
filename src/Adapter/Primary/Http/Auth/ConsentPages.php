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
use Clavia\Adapter\Primary\Http\Shared\Message;
use Clavia\Application\OAuth2\Consent\ConsentScreen;
use Fig\Http\Message\StatusCodeInterface;

/**
 * The view models of the consent screen: the question, and the page for a request that
 * is no longer there to answer.
 */
final class ConsentPages
{
    public const string PATH = '/auth/consent';

    public const string EXPIRED = 'consent.error.expired';

    private function __construct()
    {
    }

    /**
     * What the application asks for, and the two answers.
     *
     * @param non-empty-string $consentState The handle of the request on hold.
     */
    public static function question(
        ConsentScreen $screen,
        string $consentState,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::consent',
            title: Message::of('consent.title'),
            // "Allow Acme Reports to access your account?": the name the server holds, even an unvetted
            // application's, which says it named itself. When the page wears the application's look, the
            // renderer names it from that look and leaves out the name line above the heading.
            heading: Message::of('consent.heading', ['application' => $screen->clientName]),
            returnTo: self::address($consentState),
            variables: [
                'consentState' => $consentState,
                'clientName' => $screen->clientName,
                'email' => $screen->email,
                'vetted' => $screen->vetted,
                'redirectHost' => $screen->redirectHost,
                'scopes' => ScopeWording::of($screen->oidcScopes, $screen->api),
                'organization' => $screen->organization,
            ],
            error: $error,
            status: $status,
            // Allow or refuse, the browser ends up at the application.
            formOrigins: $screen->formOrigins,
            brandedHeading: Message::of('consent.heading'),
        );
    }

    /**
     * The handle stands for nothing — unknown, decided, timed out, or not this person's.
     * Shown rather than redirected: without the request there is no destination that can
     * be trusted.
     */
    public static function expired(): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::consent-expired',
            title: Message::of('consent.expired.title'),
            heading: Message::of('consent.expired.title'),
            returnTo: self::PATH,
            error: Message::of(self::EXPIRED),
            status: StatusCodeInterface::STATUS_BAD_REQUEST,
        );
    }

    /** The screen's own address, rebuilt so a page re-rendered by a failed POST keeps it. */
    private static function address(string $consentState): string
    {
        return self::PATH . '?' . http_build_query(['state' => $consentState], '', '&', PHP_QUERY_RFC3986);
    }
}
