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
use Clavia\Application\Authentication\Account\AccountMail;
use Clavia\Application\Authentication\Account\PasswordRefusal;
use Clavia\Application\Authentication\Account\SignUpFailure;
use Clavia\Domain\Identity\PasswordPolicy;
use Fig\Http\Message\StatusCodeInterface;

/**
 * The self-service account pages: sign-up, "check your inbox", the verification link's
 * confirmation, and the two halves of a password reset. Each is one decision with one primary
 * button.
 *
 * Every page that comes from a login page keeps its handle, so the person returns to the
 * same authorization request; every page a link opens on rebuilds its own address, which
 * carries the token, for the theme toggle to come back to.
 */
final class AccountPages
{
    public const string SIGN_UP_PATH = '/auth/signup';

    public const string FORGOT_PATH = '/auth/password/forgot';

    /** Why a link no longer works, an account's or a sign-in's: used already, or expired. */
    public const string LINK_NO_LONGER_WORKS = 'account.invalid_link.subtitle';

    public const string SIGN_UP_UNAVAILABLE = 'account.error.sign_up_unavailable';

    public const string TOO_MANY_SIGN_UPS = 'account.error.too_many_sign_ups';

    public const string ADDRESS_TAKEN = 'account.error.address_taken';

    public const string RESET_UNAVAILABLE = 'account.error.reset_unavailable';

    private function __construct()
    {
    }

    /**
     * @param list<string> $formOrigins
     * @param bool         $breachedPasswordsRefused Whether the hint says breached passwords are refused
     *                                               (`CLAVIA_BREACHED_PASSWORD_CHECK`).
     */
    public static function signUp(
        ?string $loginState,
        array $formOrigins,
        bool $requiresVerification,
        bool $breachedPasswordsRefused,
        string $email = '',
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::signup',
            title: Message::of('account.sign_up.title'),
            heading: Message::of('account.sign_up.title'),
            returnTo: self::withState(self::SIGN_UP_PATH, $loginState),
            variables: [
                'loginState' => $loginState ?? '',
                'email' => $email,
                'requiresVerification' => $requiresVerification,
                'passwordMinLength' => PasswordPolicy::MIN_LENGTH,
                'breachedPasswordsRefused' => $breachedPasswordsRefused,
                'loginHref' => self::withState('/auth/login', $loginState),
            ],
            error: $error,
            status: $status,
            formOrigins: $formOrigins,
        );
    }

    /** The sign-up form refused for a reason the person can act on. */
    public static function signUpMessage(SignUpFailure $reason, ?PasswordRefusal $password): Message
    {
        return match ($reason) {
            SignUpFailure::InvalidEmail => Message::of(LoginPages::INVALID_EMAIL),
            SignUpFailure::PasswordRejected => self::passwordMessage($password ?? PasswordRefusal::Policy),
            SignUpFailure::NotAvailable => Message::of(self::SIGN_UP_UNAVAILABLE),
            SignUpFailure::TooManySignUps => Message::of(self::TOO_MANY_SIGN_UPS),
            SignUpFailure::AddressTaken => Message::of(self::ADDRESS_TAKEN),
        };
    }

    /** A refused password, worded with the policy's own bounds: the page never repeats the password. */
    public static function passwordMessage(PasswordRefusal $reason): Message
    {
        return match ($reason) {
            PasswordRefusal::Policy => Message::of('account.error.password_policy', [
                'min' => PasswordPolicy::MIN_LENGTH,
                'max' => PasswordPolicy::MAX_BYTES,
            ]),
            PasswordRefusal::Breached => Message::of('account.error.password_breached'),
        };
    }

    public static function signUpStatus(SignUpFailure $reason): int
    {
        return match ($reason) {
            SignUpFailure::TooManySignUps => StatusCodeInterface::STATUS_TOO_MANY_REQUESTS,
            SignUpFailure::AddressTaken => StatusCodeInterface::STATUS_CONFLICT,
            SignUpFailure::InvalidEmail,
            SignUpFailure::PasswordRejected,
            SignUpFailure::NotAvailable => StatusCodeInterface::STATUS_BAD_REQUEST,
        };
    }

    /**
     * Something was mailed — or, to someone who must not learn whether an address has an
     * account, may have been.
     *
     * @param 'sign-up'|'reset'|'unverified' $why What the mail is for.
     */
    public static function checkInbox(string $email, string $why, ?string $loginState): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::check-inbox',
            title: Message::of('account.check_inbox.title'),
            heading: Message::of('account.check_inbox.title'),
            returnTo: self::withState('/auth/login', $loginState),
            variables: [
                'email' => $email,
                'why' => $why,
                // Nothing arrived: back to the form that sent it, for the same request.
                'againHref' => self::withState(match ($why) {
                    'sign-up' => self::SIGN_UP_PATH,
                    'reset' => self::FORGOT_PATH,
                    'unverified' => '/auth/login',
                }, $loginState),
            ],
        );
    }

    /** The question a verification link opens on. */
    public static function confirmEmail(
        string $email,
        #[\SensitiveParameter] string $token,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::verify-email',
            title: Message::of('account.verify.title'),
            heading: Message::of('account.verify.title'),
            returnTo: self::linkAddress(AccountMail::VERIFY_PATH, $token),
            variables: ['stage' => 'confirm', 'email' => $email, 'token' => $token, 'loginHref' => '/auth/login'],
            error: $error,
            status: $status,
        );
    }

    public static function emailVerified(string $email, ?string $loginState): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::verify-email',
            title: Message::of('account.verified.title'),
            heading: Message::of('account.verified.title'),
            returnTo: self::withState('/auth/login', $loginState),
            variables: [
                'stage' => 'verified',
                'email' => $email,
                'token' => '',
                'loginHref' => self::withState('/auth/login', $loginState),
            ],
        );
    }

    /**
     * A dead link, for either purpose, the same whatever made it so: its words say why a link dies, and the
     * one way on is the sign-in page.
     */
    public static function invalidLink(): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::verify-email',
            title: Message::of('account.invalid_link.title'),
            heading: Message::of('account.invalid_link.title'),
            returnTo: '/auth/login',
            variables: ['stage' => 'failed', 'email' => '', 'token' => '', 'loginHref' => '/auth/login'],
            status: StatusCodeInterface::STATUS_BAD_REQUEST,
        );
    }

    public static function forgot(
        ?string $loginState,
        string $email = '',
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::password-forgot',
            title: Message::of('account.forgot.title'),
            heading: Message::of('account.forgot.title'),
            returnTo: self::withState(self::FORGOT_PATH, $loginState),
            variables: [
                'loginState' => $loginState ?? '',
                'email' => $email,
                'loginHref' => self::withState('/auth/login', $loginState),
            ],
            error: $error,
            status: $status,
        );
    }

    /**
     * The new-password form a reset link opens on.
     *
     * @param bool $breachedPasswordsRefused Whether the hint says breached passwords are refused
     *                                       (`CLAVIA_BREACHED_PASSWORD_CHECK`).
     */
    public static function resetForm(
        string $email,
        #[\SensitiveParameter] string $token,
        bool $breachedPasswordsRefused,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::password-reset',
            title: Message::of('account.reset.title'),
            heading: Message::of('account.reset.title'),
            returnTo: self::linkAddress(AccountMail::RESET_PATH, $token),
            variables: [
                'stage' => 'form',
                'email' => $email,
                'token' => $token,
                'loginHref' => '/auth/login',
                'passwordMinLength' => PasswordPolicy::MIN_LENGTH,
                'breachedPasswordsRefused' => $breachedPasswordsRefused,
            ],
            error: $error,
            status: $status,
        );
    }

    public static function passwordChanged(string $email, ?string $loginState): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::password-reset',
            title: Message::of('account.password_changed.title'),
            heading: Message::of('account.password_changed.title'),
            returnTo: self::withState('/auth/login', $loginState),
            variables: [
                'stage' => 'changed',
                'email' => $email,
                'token' => '',
                'passwordMinLength' => PasswordPolicy::MIN_LENGTH,
                'loginHref' => self::withState('/auth/login', $loginState),
            ],
        );
    }

    /** Where a link-opened page lives: its own path with the token, rebuilt, never taken from the request. */
    public static function linkAddress(string $path, #[\SensitiveParameter] string $token): string
    {
        return $path . '?' . http_build_query(['token' => $token], '', '&', PHP_QUERY_RFC3986);
    }

    /** A page's address with the login page's handle, so the request it serves is not lost. */
    public static function withState(string $path, ?string $loginState): string
    {
        return $loginState === null || $loginState === ''
            ? $path
            : $path . '?' . http_build_query(['state' => $loginState], '', '&', PHP_QUERY_RFC3986);
    }
}
