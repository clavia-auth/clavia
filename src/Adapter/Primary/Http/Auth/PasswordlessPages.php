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
use Clavia\Adapter\Primary\Http\Shared\RequestCookies;
use Clavia\Adapter\Primary\Http\Shared\RequestParameterReader;
use Clavia\Application\Authentication\Passwordless\PasswordlessFailure;
use Clavia\Application\Authentication\Passwordless\PasswordlessPrompt;
use Clavia\Application\Authentication\Passwordless\SignInMail;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The pages of a passwordless sign-in: where the code is typed, and the link's three
 * stages — sent, confirm, failed — and the words for each way it can go wrong. Each is
 * one decision with one primary button.
 */
final class PasswordlessPages
{
    public const string CODE_PATH = '/auth/passwordless/code';

    /** Where a sign-in link lands (the address the mail carries). */
    public const string VERIFY_PATH = SignInMail::LINK_PATH;

    public const string INVALID_CODE = 'passwordless.error.invalid_code';

    public const string ACCOUNT_DISABLED = 'passwordless.error.account_disabled';

    private function __construct()
    {
    }

    /**
     * Where the code is typed, with a way to a link instead: the same address and the same login handle,
     * posted to the start, so nobody types their address again and the request is not lost.
     */
    public static function code(
        PasswordlessPrompt $prompt,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::passwordless-code',
            title: Message::of('passwordless.code.heading'),
            heading: Message::of('passwordless.code.heading'),
            returnTo: self::CODE_PATH,
            variables: [
                'email' => $prompt->email,
                'loginState' => $prompt->loginState ?? '',
                'loginHref' => AccountPages::withState('/auth/login', $prompt->loginState),
            ],
            error: $error,
            status: $status,
            formOrigins: $prompt->formOrigins,
        );
    }

    /**
     * A link is on its way: where it went, and for how long it works, as the mail says.
     *
     * @param non-empty-string $email
     * @param positive-int     $lifetimeSeconds
     */
    public static function linkSent(string $email, int $lifetimeSeconds, ?string $loginState = null): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::passwordless-link',
            title: Message::of('account.check_inbox.title'),
            heading: Message::of('account.check_inbox.title'),
            returnTo: AccountPages::withState('/auth/login', $loginState),
            variables: [
                'stage' => 'sent',
                'email' => $email,
                'token' => '',
                // As the mail words it: whole minutes, rounded up (the setting is at most an hour).
                'minutes' => intdiv($lifetimeSeconds + 59, 60),
                'loginHref' => AccountPages::withState('/auth/login', $loginState),
                'application' => null,
                'deadLink' => false,
            ],
        );
    }

    /**
     * The question a link opens on. Its address carries the token, which is why it is
     * rebuilt here — the theme toggle comes back to it — and why the page sends no
     * `Referer` beyond this origin.
     */
    public static function linkConfirm(
        PasswordlessPrompt $prompt,
        #[\SensitiveParameter] string $token,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::passwordless-link',
            title: Message::of('login.title'),
            heading: Message::of('passwordless.confirm.heading', ['email' => $prompt->email]),
            returnTo: self::linkAddress($token),
            variables: [
                'stage' => 'confirm',
                'email' => $prompt->email,
                'token' => $token,
                'minutes' => 0,
                'loginHref' => '/auth/login',
                'application' => $prompt->application,
                'deadLink' => false,
            ],
            error: $error,
            status: $status,
            formOrigins: $prompt->formOrigins,
        );
    }

    /**
     * A sign-in that cannot go on from here, and the way back to the sign-in page. A link that no longer
     * works says so in its own words, as an account's link does; anything else is the reason, as an error.
     */
    public static function failed(PasswordlessFailure $reason): HtmlPage
    {
        $deadLink = $reason === PasswordlessFailure::InvalidLink || $reason === PasswordlessFailure::Expired;

        return new HtmlPage(
            template: 'auth::passwordless-link',
            title: Message::of('passwordless.failed.title'),
            heading: $deadLink
                ? Message::of('account.invalid_link.title')
                : Message::of('passwordless.failed.heading'),
            returnTo: '/auth/login',
            variables: [
                'stage' => 'failed',
                'email' => '',
                'token' => '',
                'minutes' => 0,
                'loginHref' => '/auth/login',
                'application' => null,
                'deadLink' => $deadLink,
            ],
            error: $deadLink ? null : self::message($reason),
            status: self::status($reason),
        );
    }

    /** What the person is told, for every way a passwordless sign-in can stop. */
    public static function message(PasswordlessFailure $reason): Message
    {
        return match ($reason) {
            PasswordlessFailure::InvalidRequest => Message::of(LoginPages::INVALID_EMAIL),
            PasswordlessFailure::NotAvailable => Message::of(LoginPages::EMAIL_UNAVAILABLE),
            PasswordlessFailure::TooManyEmails => Message::of(LoginPages::TOO_MANY_EMAILS),
            PasswordlessFailure::MailUnavailable => Message::of(LoginPages::MAIL_UNAVAILABLE),
            PasswordlessFailure::Expired,
            PasswordlessFailure::InvalidLink => Message::of(AccountPages::LINK_NO_LONGER_WORKS),
            PasswordlessFailure::AccountDisabled => Message::of(self::ACCOUNT_DISABLED),
        };
    }

    public static function status(PasswordlessFailure $reason): int
    {
        return match ($reason) {
            PasswordlessFailure::TooManyEmails => StatusCodeInterface::STATUS_TOO_MANY_REQUESTS,
            PasswordlessFailure::MailUnavailable => StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
            PasswordlessFailure::AccountDisabled => StatusCodeInterface::STATUS_FORBIDDEN,
            PasswordlessFailure::InvalidRequest,
            PasswordlessFailure::NotAvailable,
            PasswordlessFailure::Expired,
            PasswordlessFailure::InvalidLink => StatusCodeInterface::STATUS_BAD_REQUEST,
        };
    }

    public static function linkAddress(#[\SensitiveParameter] string $token): string
    {
        return self::VERIFY_PATH . '?' . http_build_query(['token' => $token], '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * The passwordless challenge a page serves, for its look and its language (#438): the code page's
     * cookie, or the token of the link the page opens on. Only on those two pages: the cookie's path is all
     * of `/auth`, and a challenge left behind must not dress another page in its application's look.
     */
    public static function heldChallenge(ServerRequestInterface $request): ?string
    {
        return match ($request->getUri()->getPath()) {
            self::CODE_PATH => RequestCookies::first($request, AuthCookies::PASSWORDLESS),
            self::VERIFY_PATH => RequestParameterReader::queryAndForm($request)->get('token'),
            default => null,
        };
    }
}
