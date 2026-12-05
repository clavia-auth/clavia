<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

use Clavia\Application\Port\LoginStateStore;
use Clavia\Domain\Authentication\AuthenticationLevel;
use Clavia\Domain\Authentication\AuthenticationRequirement;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\Mfa\MfaFactorRepository;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\OAuth2\UiLocales;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * Send a signed-in person to set up what a request asks for and they do not hold: the request is
 * held behind a login state, which the page carries and comes back to.
 *
 * **A second factor**, when the request is met by MFA (docs/design/mfa-policies.md §5.3): for an
 * account that has none, the two-factor settings, where an authenticator app or a passkey is set
 * up.
 *
 * **A passkey**, when it is not (docs/design/passkey-policies.md §5.2): the page where one is
 * made, for an account that holds none and may hold one more, from
 *
 * - a session already at the MFA level, which has given every factor the account holds; or
 * - an account with no second factor at all.
 *
 * A one-factor session of an account that does hold a factor is not enough: that factor is asked
 * first ({@see AskForStrongerSignIn}). So setting up on the way is never easier than the account
 * pages, which a sign-in giving every factor leads to.
 *
 * Trust on first use, where the session is one factor: whoever holds the password of an account
 * with no second factor can set up their own. So only an account whose address is verified may,
 * and that address is where the notice goes ({@see FinishEnrolmentOnTheWay},
 * {@see EnrolmentNotice}). NIST SP 800-63B §6.1.2.1 asks for a sign-in at the level the new
 * authenticator will serve; from one factor this falls short, knowingly.
 */
final readonly class BeginEnrolmentOnTheWay
{
    /**
     * @param PasskeyRepository|null $passkeys   Null when passkeys are off: nobody can make one.
     * @param positive-int           $maxPerUser `CLAVIA_PASSKEY_MAX_PER_USER`.
     */
    public function __construct(
        private UserRepository $users,
        private MfaFactorRepository $factors,
        private ?PasskeyRepository $passkeys,
        private LoginStateStore $loginStates,
        private SecretGenerator $secrets,
        private int $maxPerUser,
    ) {
    }

    /**
     * @param string         $nextUrl           The request to resume: a local path.
     * @param UiLocales|null $uiLocales         The languages the request asked its pages in, for the
     *                                          enrolment pages.
     * @param bool           $replacingAPasskey Whether the person says they cannot use the passkeys they
     *                                          hold (§5.3): holding some then does not stand in the way.
     *
     * @return StrongerSignIn|null Where to send them, and the login state's handle; null when this person
     *                             may not set up here what the request asks for.
     */
    public function __invoke(
        Session $session,
        AuthenticationRequirement $requirement,
        string $nextUrl,
        ?ClientId $clientId,
        ?UiLocales $uiLocales = null,
        bool $replacingAPasskey = false,
    ): ?StrongerSignIn {
        $user = $this->users->find($session->userId);
        if ($user === null || ! $user->isActive()) {
            return null;
        }
        $hasApp = $this->factors->find($user->id)?->isConfirmed() ?? false;
        $passkeysHeld = $this->passkeys?->countOf($user->id) ?? 0;
        $hasNoFactor = ! $hasApp && $passkeysHeld === 0;
        // Trust on first use, and only where the notice has somewhere to go.
        $mayStartFromOneFactor = $hasNoFactor && $user->isEmailVerified();

        if ($requirement->accepts(AuthenticationLevel::Mfa)) {
            return $mayStartFromOneFactor
                ? $this->hold(StrongerSignInStep::Enrolment, new LoginState($nextUrl, $clientId, $uiLocales))
                : null;
        }

        if (
            $this->passkeys === null
            || $passkeysHeld >= $this->maxPerUser
            || ($passkeysHeld > 0 && ! $replacingAPasskey)
        ) {
            return null;
        }
        $hasGivenEveryFactor = AuthenticationLevel::of($session->methods) !== null;

        return $hasGivenEveryFactor || $mayStartFromOneFactor
            ? $this->hold(
                StrongerSignInStep::PasskeySetup,
                new LoginState($nextUrl, $clientId, $uiLocales, passkeySetup: PasskeySetup::Required),
            )
            : null;
    }

    /**
     * Whether this person could make a passkey here once their session has given every factor the
     * account holds: passkeys are on, the account is active, and it holds none. What
     * {@see AskForStrongerSignIn} asks before sending somebody to give an authenticator app's code
     * on the way to a passkey: nobody is asked for a code that leads nowhere.
     */
    public function passkeyWithinReach(Session $session): bool
    {
        return $this->passkeys !== null
            && ($this->users->find($session->userId)?->isActive() ?? false)
            && $this->passkeys->countOf($session->userId) === 0;
    }

    private function hold(StrongerSignInStep $step, LoginState $request): StrongerSignIn
    {
        $handle = $this->secrets->token();
        $this->loginStates->put($handle, $request);

        return new StrongerSignIn($step, $handle);
    }
}
