<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Shared\ClientAddress;
use Clavia\Adapter\Primary\Http\Shared\Message;
use Clavia\Adapter\Primary\Http\Shared\RequestCookies;
use Clavia\Adapter\Primary\Http\Shared\RequestParameterReader;
use Clavia\Application\Authentication\Mfa\BeginPasskeySecondFactor;
use Clavia\Application\Authentication\Mfa\CompletePasskeySecondFactor;
use Clavia\Application\Authentication\Mfa\CompleteSecondFactor;
use Clavia\Application\Authentication\Mfa\DescribeSecondFactorPage;
use Clavia\Application\Authentication\Mfa\PasskeySecondFactorAttempt;
use Clavia\Application\Authentication\Mfa\ReplaceLostPasskey;
use Clavia\Application\Authentication\Mfa\SecondFactorAttempt;
use Clavia\Application\Authentication\Mfa\SecondFactorOutcome;
use Clavia\Application\Authentication\Mfa\SecondFactorPage;
use Clavia\Application\Authentication\Mfa\SecondFactorRejected;
use Clavia\Application\Authentication\SignIn\SignedIn;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET|POST /auth/mfa` and `POST /auth/mfa/passkey` — the second step of a sign-in.
 *
 * Reached only with a challenge cookie, set when a correct password met an account with a
 * second factor. Without a live challenge there is nothing to answer, and the browser goes
 * back to the login page. The account answers with the factor it carries: a code from its
 * authenticator app, or — when it holds one — a passkey, the page then carrying the options of a
 * fresh ceremony behind the `clavia_webauthn` cookie, with `passkeys.js` posting the browser's
 * answer to `/auth/mfa/passkey`. A wrong answer of either kind re-renders the page (401) while
 * the challenge has attempts left; the last one sends the browser back to its password.
 *
 * A **recovery code** answers too, and is reached on purpose: `?recovery=1` is the same challenge
 * with the recovery-code field in place of the usual one (#299). It is offered by a link, never as
 * a second way in — except where it is the only way left to answer, when it is the screen itself.
 * The POST is the same either way, and so is {@see CompleteSecondFactor}: the screen is a
 * presentation, and no rule of the domain turns on it.
 *
 * `POST /auth/mfa/passkey/new` is for somebody a step-up asks for a passkey who cannot use theirs
 * (docs/design/passkey-policies.md §5.3): the page offers it only where nothing else can answer
 * and every other factor was given, and {@see ReplaceLostPasskey} decides.
 */
final readonly class MfaChallengeHandler implements RequestHandlerInterface
{
    public const string PASSKEY_PATH = '/auth/mfa/passkey';

    public const string REPLACE_PASSKEY_PATH = self::PASSKEY_PATH . '/new';

    public function __construct(
        private DescribeSecondFactorPage $describe,
        private CompleteSecondFactor $complete,
        private BeginPasskeySecondFactor $beginPasskey,
        private CompletePasskeySecondFactor $completePasskey,
        private ReplaceLostPasskey $replacePasskey,
        private AuthPageResponder $responder,
        private AuthCookies $cookies,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $challenge = RequestCookies::first($request, AuthCookies::MFA_CHALLENGE);
        $page = ($this->describe)($challenge);
        if ($challenge === null || $page === null) {
            return $this->backToLogin();
        }

        if ($request->getMethod() !== RequestMethodInterface::METHOD_POST) {
            // The recovery screen is asked for, never offered: a recovery code is what somebody falls
            // back on, not a second way in (#299).
            $recovery = RequestParameterReader::query($request)->get(MfaPages::RECOVERY_QUERY) !== null;

            return $this->page($request, $challenge, $page, recovery: $recovery);
        }

        $form = RequestParameterReader::form($request);
        if (! CsrfToken::isValid($request, $form->get('csrf_token'))) {
            return $this->page(
                $request,
                $challenge,
                $page,
                Message::of(LoginPages::EXPIRED_FORM),
                StatusCodeInterface::STATUS_BAD_REQUEST,
                $form->get(MfaPages::RECOVERY_QUERY) !== null,
            );
        }

        if ($request->getUri()->getPath() === self::REPLACE_PASSKEY_PATH) {
            return $this->replacePasskey($request, $challenge);
        }

        if ($request->getUri()->getPath() === self::PASSKEY_PATH) {
            return $this->answered($request, $challenge, $page, ($this->completePasskey)(new PasskeySecondFactorAttempt(
                $challenge,
                RequestCookies::first($request, AuthCookies::WEBAUTHN) ?? '',
                $form->get('credential') ?? '',
                ClientAddress::of($request),
                RequestCookies::first($request, $this->cookies->sessionCookieName),
            )), Message::of(MfaPages::INVALID_PASSKEY));
        }

        return $this->answered($request, $challenge, $page, ($this->complete)(new SecondFactorAttempt(
            $challenge,
            $form->get('code') ?? '',
            ClientAddress::of($request),
            RequestCookies::first($request, $this->cookies->sessionCookieName),
        )), Message::of(MfaPages::INVALID_CODE), $form->get(MfaPages::RECOVERY_QUERY) !== null);
    }

    private function answered(
        ServerRequestInterface $request,
        string $challenge,
        SecondFactorPage $page,
        SecondFactorOutcome $outcome,
        Message $rejected,
        bool $recovery = false,
    ): ResponseInterface {
        if ($outcome instanceof SignedIn) {
            return $this->responder->redirect($outcome->nextUrl, [
                $this->cookies->session($outcome->sessionId),
                $this->cookies->expireMfaChallenge(),
                $this->cookies->expireWebAuthn(),
                $this->cookies->expireCsrf(),
            ]);
        }
        if ($outcome instanceof SecondFactorRejected) {
            // A refused recovery code is asked for again on the screen it was typed on.
            return $this->page(
                $request,
                $challenge,
                $page,
                $rejected,
                StatusCodeInterface::STATUS_UNAUTHORIZED,
                $recovery,
            );
        }

        return $this->backToLogin();
    }

    /**
     * The page, with a fresh passkey ceremony when the account can answer with one: a ceremony
     * answers once, so every rendering opens its own.
     */
    private function page(
        ServerRequestInterface $request,
        string $challenge,
        SecondFactorPage $page,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
        bool $recovery = false,
    ): ResponseInterface {
        // The recovery screen asks for a code and nothing else, so it opens no ceremony.
        $options = $page->passkey && ! ($recovery && $page->recoveryCode) ? ($this->beginPasskey)($challenge) : null;

        return $this->responder->page(
            $request,
            MfaPages::challenge($page, $options, $error, $status, $recovery),
            $options === null ? [] : [$this->cookies->webauthn($options->handle)],
        );
    }

    /**
     * Somebody asked for a passkey who cannot use theirs: to the page that makes another, holding
     * the request the step-up was for. Where they may not (a one-factor session, an account already
     * holding as many as it may), to their passkeys, where one can be removed.
     */
    private function replacePasskey(ServerRequestInterface $request, string $challenge): ResponseInterface
    {
        $held = ($this->replacePasskey)(
            $challenge,
            RequestCookies::first($request, $this->cookies->sessionCookieName),
        );

        return $held === null
            ? $this->responder->redirect(PasskeyPages::PATH)
            : $this->responder->redirect(PasskeyPages::setupAddress($held), [
                $this->cookies->expireMfaChallenge(),
                $this->cookies->expireWebAuthn(),
            ]);
    }

    private function backToLogin(): ResponseInterface
    {
        return $this->responder->redirect('/auth/login', [
            $this->cookies->expireMfaChallenge(),
            $this->cookies->expireWebAuthn(),
        ]);
    }
}
