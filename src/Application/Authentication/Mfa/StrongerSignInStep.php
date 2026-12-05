<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

/**
 * How a signed-in person gets from the sign-in they have to the one a request asks for
 * ({@see AskForStrongerSignIn}): which page, by what it does.
 */
enum StrongerSignInStep
{
    /** Give a factor they hold: the second-factor page, behind a step-up challenge. */
    case StepUp;
    /** Set a second factor up: the two-factor settings, holding the request. */
    case Enrolment;
    /** Make a passkey: the passkey page, holding the request. */
    case PasskeySetup;
}
