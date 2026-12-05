<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

use Clavia\Domain\Authentication\AuthenticationLevel;
use Clavia\Domain\Authentication\AuthenticationRequirement;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\OAuth2\UiLocales;

/**
 * What a signed-in person is asked for when their session falls short of a request: the one
 * place that orders it, for the authorization endpoint and for device approval
 * (docs/design/mfa-policies.md §5.1, docs/design/passkey-policies.md §5.1). In order:
 *
 * 1. a factor they hold that reaches a level the request accepts: a step-up;
 * 2. when the request asks for more than MFA and their session is one factor, a factor they hold
 *    that reaches MFA: a step-up to that level first. A person climbs with what they hold
 *    before they enrol more, so nobody makes a passkey on the strength of a password while an
 *    authenticator app sits unasked. Only where a passkey is then within their reach: a code
 *    that could lead nowhere is not asked for;
 * 3. setting one up on the way ({@see BeginEnrolmentOnTheWay}): a second factor, or a passkey;
 * 4. nothing: the request cannot be met, and the caller says so.
 *
 * Every step goes back to the same request, which is decided again with the session as it then
 * is: this decides one step, never the whole climb.
 */
final readonly class AskForStrongerSignIn
{
    public function __construct(
        private BeginStepUp $beginStepUp,
        private BeginEnrolmentOnTheWay $beginEnrolment,
    ) {
    }

    /**
     * @param string         $nextUrl   The request to come back to: a local path.
     * @param UiLocales|null $uiLocales The languages the request asked its pages in.
     *
     * @return StrongerSignIn|null Null when nothing this person holds, or could set up here, would do.
     */
    public function __invoke(
        Session $session,
        AuthenticationRequirement $requirement,
        string $nextUrl,
        ?ClientId $clientId,
        ?UiLocales $uiLocales = null,
    ): ?StrongerSignIn {
        $challenge = ($this->beginStepUp)($session, $requirement, $nextUrl, $clientId, $uiLocales);
        if (
            $challenge === null
            && ! $requirement->accepts(AuthenticationLevel::Mfa)
            && AuthenticationLevel::of($session->methods) === null
            && $this->beginEnrolment->passkeyWithinReach($session)
        ) {
            $mfa = AuthenticationRequirement::none()->withMinimum(AuthenticationLevel::Mfa);
            $challenge = ($this->beginStepUp)($session, $mfa, $nextUrl, $clientId, $uiLocales);
        }
        if ($challenge !== null) {
            return new StrongerSignIn(StrongerSignInStep::StepUp, $challenge);
        }

        return ($this->beginEnrolment)($session, $requirement, $nextUrl, $clientId, $uiLocales);
    }
}
