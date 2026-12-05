<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

use Clavia\Application\Authentication\Sessions;
use Clavia\Application\Port\MfaChallengeStore;

/**
 * Somebody asked for a passkey says they cannot use theirs: let them make another, on the way
 * to the request the step-up was for (docs/design/passkey-policies.md §5.3).
 *
 * Only from a step-up, in the browser whose session it would raise, and only where
 * {@see BeginEnrolmentOnTheWay} would let them: a session that has given every factor the
 * account holds (a password and a recovery code, for somebody whose passkey is gone), never a
 * one-factor session, and an account that may hold one more passkey. It gives them nothing the
 * account's own passkey page would not.
 *
 * The step-up is then over: the request is decided again once the passkey is made, and asks for
 * it.
 */
final readonly class ReplaceLostPasskey
{
    public function __construct(
        private MfaChallengeStore $challenges,
        private Sessions $sessions,
        private BeginEnrolmentOnTheWay $beginEnrolment,
    ) {
    }

    /**
     * @param string|null $challenge The step-up challenge's handle, from the browser's cookie.
     * @param string|null $sessionId The browser's session identifier.
     *
     * @return non-empty-string|null The handle of the login state holding the request, for the passkey
     *                               page; null when this is not theirs to ask, or they may not.
     */
    public function __invoke(
        #[\SensitiveParameter] ?string $challenge,
        #[\SensitiveParameter] ?string $sessionId,
    ): ?string {
        $pending = $challenge === null || $challenge === '' ? null : $this->challenges->find($challenge);
        if ($challenge === null || $challenge === '' || $pending === null || $pending->requirement === null) {
            return null;
        }
        $session = $this->sessions->resolve($sessionId);
        if ($session === null || $pending->stepUpOf === null || $session->sid !== $pending->stepUpOf) {
            return null;
        }

        $held = ($this->beginEnrolment)(
            $session,
            $pending->requirement,
            $pending->nextUrl,
            $pending->clientId,
            $pending->uiLocales,
            replacingAPasskey: true,
        );
        if ($held === null || $held->step !== StrongerSignInStep::PasskeySetup) {
            return null;
        }
        $this->challenges->close($challenge);

        return $held->handle;
    }
}
