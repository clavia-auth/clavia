<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

use Clavia\Application\Clients\VettedClients;
use Clavia\Application\Port\MfaChallengeStore;
use Clavia\Domain\Authentication\AuthenticationLevel;
use Clavia\Domain\Client\ClientRepository;

/**
 * What the second-factor page needs: whether there is a challenge to answer at all, which
 * second factors can answer it ({@see SecondFactors}), whether it is a step-up and for which
 * application, and the origins the sign-in it finishes may
 * end at — the application's redirect origins, for the page's `form-action` (see the auth
 * pages' CSP).
 */
final readonly class DescribeSecondFactorPage
{
    public function __construct(
        private MfaChallengeStore $challenges,
        private ClientRepository $clients,
        private SecondFactors $secondFactors,
        private VettedClients $vetted,
    ) {
    }

    /**
     * Null when there is no challenge.
     */
    public function __invoke(#[\SensitiveParameter] ?string $challenge): ?SecondFactorPage
    {
        $pending = $challenge === null || $challenge === '' ? null : $this->challenges->find($challenge);
        if ($pending === null) {
            return null;
        }
        $client = $pending->clientId === null ? null : $this->clients->find($pending->clientId);

        $offered = $this->secondFactors->offeredFor($pending);

        return new SecondFactorPage(
            $client?->redirectOrigins() ?? [],
            $offered->authenticatorApp,
            $offered->passkey,
            $offered->recoveryCode,
            $pending->isStepUp(),
            // A name nobody checked is not printed on a sign-in page (docs/design/open-client-registration.md §5.3).
            $client !== null && $this->vetted->isVetted($client->id) ? $client->name : null,
            // A step-up only a passkey answers, for somebody who has already given every other factor
            // they hold: the one case where "I cannot use my passkey" has nowhere else to go
            // (docs/design/passkey-policies.md §5.3). Never for a one-factor session.
            $pending->isStepUp()
                && $offered->passkey
                && ! $offered->code()
                && AuthenticationLevel::of($pending->firstFactor) !== null,
        );
    }
}
