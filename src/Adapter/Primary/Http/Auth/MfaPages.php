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
use Clavia\Application\Authentication\Mfa\EnrolmentOnTheWay;
use Clavia\Application\Authentication\Mfa\MfaStatus;
use Clavia\Application\Authentication\Mfa\SecondFactorPage;
use Clavia\Application\Authentication\Mfa\TotpEnrollment;
use Clavia\Application\Authentication\Passkey\AssertionOptions;
use Fig\Http\Message\StatusCodeInterface;

/**
 * The view models of the two-factor pages: the second step of a sign-in, and the
 * settings where the account holder turns it on and off.
 */
final class MfaPages
{
    public const string CHALLENGE_PATH = '/auth/mfa';

    /** Where the recovery screen is asked for: the same challenge, with the recovery-code field. */
    public const string RECOVERY_QUERY = 'recovery';

    public const string RECOVERY_PATH = self::CHALLENGE_PATH . '?' . self::RECOVERY_QUERY . '=1';

    /** The module the recovery codes' page runs, so they can be copied or saved on the one showing. */
    public const string CODES_SCRIPT = '/auth/static/recovery-codes.js';

    public const string SETTINGS_PATH = '/auth/mfa/enroll';

    /** Back to the request that sent the person to set a second factor up. */
    public const string CONTINUE_PATH = '/auth/mfa/enroll/continue';

    public const string INVALID_CODE = 'mfa.error.invalid_code';

    public const string INVALID_PASSKEY = 'mfa.error.invalid_passkey';

    public const string INVALID_SETUP_CODE = 'mfa.error.invalid_setup_code';

    /**
     * Configuration, not the person's mistake — said plainly rather than as a 500,
     * because whoever reads it on a fresh deployment is the one who can fix it.
     */
    public const string ENCRYPTION_UNAVAILABLE = 'mfa.error.encryption_unavailable';

    private function __construct()
    {
    }

    /**
     * The second step: a passkey when the account holds one, a code from the app when it uses
     * one, and a recovery code either way. With a passkey the page loads `passkeys.js`, and
     * carries the ceremony's options in an escaped attribute.
     */
    public static function challenge(
        SecondFactorPage $page,
        ?AssertionOptions $passkey = null,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
        bool $recovery = false,
    ): HtmlPage {
        // A recovery code is a recovery procedure, not a second way in: the challenge asks for the factor
        // the person carries, and the recovery screen is reached on purpose — or straight away where a
        // recovery code is all that is left to answer with.
        $onlyWayLeft = ! $page->authenticatorApp && $passkey === null;
        $recoveryScreen = $page->recoveryCode && ($recovery || $onlyWayLeft);

        return new HtmlPage(
            template: 'auth::mfa-challenge',
            title: Message::of('mfa.title'),
            heading: Message::of(match (true) {
                $recoveryScreen => 'mfa.challenge.heading_recovery',
                $passkey !== null || $page->stepUp => 'mfa.challenge.heading_confirm',
                default => 'mfa.challenge.heading_app',
            }),
            // The theme and the language come back to the screen they were changed on.
            returnTo: $recoveryScreen ? self::RECOVERY_PATH : self::CHALLENGE_PATH,
            variables: [
                'authenticatorApp' => $page->authenticatorApp,
                'codeField' => $recoveryScreen || $page->authenticatorApp,
                'recoveryScreen' => $recoveryScreen,
                // The way to the recovery screen, and the way back from it: each shown only where there
                // is somewhere to go, and the way back naming what is there.
                'lostDevice' => ! $recoveryScreen && $page->recoveryCode,
                'recoveryPath' => self::RECOVERY_PATH,
                // The recovery screen opens no ceremony, so what the account can answer with is read from
                // the page, not from the options.
                'goBack' => ! $recoveryScreen ? null : match (true) {
                    $page->passkey && $page->authenticatorApp => 'both',
                    $page->passkey => 'passkey',
                    $page->authenticatorApp => 'app',
                    default => null,
                },
                // A step-up says who asks for more, and why the person signed in is asked again.
                'stepUp' => $page->stepUp,
                'application' => $page->application,
                // For somebody who cannot use the passkey a step-up asks for, and has nothing else to give.
                'replacePasskey' => $page->replacePasskey && ! $recoveryScreen,
                'passkeyOptions' => $recoveryScreen || $passkey === null
                    ? null
                    : json_encode(PasskeyPages::requestOptions($passkey), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            ],
            error: $error,
            status: $status,
            formOrigins: $page->formOrigins,
            script: $recoveryScreen || $passkey === null ? null : PasskeyPages::SCRIPT,
        );
    }

    /**
     * Whether it is on, the account's passkeys, and the way to change either — or, on the way to
     * an application requiring a second factor, what it asks and the ways to set one up.
     */
    public static function settings(
        MfaStatus $status,
        ?Message $error = null,
        int $httpStatus = StatusCodeInterface::STATUS_OK,
        ?EnrolmentOnTheWay $onTheWay = null,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::mfa-settings',
            title: Message::of('mfa.title'),
            heading: Message::of($onTheWay === null ? 'mfa.title' : 'mfa.set_up.title'),
            returnTo: self::SETTINGS_PATH,
            variables: [
                'email' => $status->email,
                'enabled' => $status->enabled,
                'recoveryCodesLeft' => $status->recoveryCodesLeft,
                'passkeys' => $status->passkeys,
                'onTheWay' => $onTheWay !== null,
                'application' => $onTheWay?->application,
                'loginState' => $onTheWay->loginState ?? '',
            ],
            error: $error,
            status: $httpStatus,
        );
    }

    /** The seed to scan or type, and the field for the code that proves it. */
    public static function setUp(
        TotpEnrollment $enrollment,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
        ?EnrolmentOnTheWay $onTheWay = null,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::mfa-setup',
            title: Message::of('mfa.set_up.title'),
            heading: Message::of('mfa.set_up.heading'),
            variables: [
                'secret' => $enrollment->secret,
                'qrSvg' => QrCodeSvg::of($enrollment->provisioningUri),
                'loginState' => $onTheWay->loginState ?? '',
            ],
            error: $error,
            status: $status,
            wide: true,
        );
    }

    /**
     * "Save your recovery codes": shown this once, with the ways to keep them, and, on the way to an
     * application, the way back to it.
     *
     * @param list<string> $codes
     */
    public static function recoveryCodes(array $codes, ?EnrolmentOnTheWay $onTheWay = null): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::mfa-codes',
            title: Message::of('mfa.codes.title'),
            heading: Message::of('mfa.codes.heading'),
            variables: [
                'codes' => $codes,
                'loginState' => $onTheWay->loginState ?? '',
                // "Continue to Acme Reports": the application the held request goes back to.
                'application' => $onTheWay?->application,
            ],
            wide: true,
            // Continuing ends at the application's redirect URI (see the auth pages' CSP).
            formOrigins: $onTheWay === null ? [] : $onTheWay->formOrigins,
            script: self::CODES_SCRIPT,
        );
    }
}
