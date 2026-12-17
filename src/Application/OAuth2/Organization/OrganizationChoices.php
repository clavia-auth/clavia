<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Organization;

use Clavia\Application\Authentication\SignIn\HeldSignInRequest;
use Clavia\Application\Authentication\SignIn\SignInRequestExpired;
use Clavia\Application\Clients\VettedClients;
use Clavia\Application\OAuth2\RequestParameters;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Application\Port\PushedAuthorizationRequestStore;
use Clavia\Domain\Authentication\LocalPath;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\OrganizationChoice;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\OAuth2\PushedAuthorizationRequest;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\InvalidValue;

/**
 * The organisation picker (`/auth/organization`, docs/design/multi-tenancy-organisations.md §5.1, step 3): an
 * application requires an organisation, the request named none, and the person chooses among theirs.
 *
 * The request waits as a pushed request (RFC 9126) under a handle the browser never sees; the choice is written into
 * its parameters there, and the browser goes back to it by reference. The authorization endpoint then decides it as a
 * request naming that organisation, the membership checked again, so the choice can grant nothing the parameter could
 * not. Only the person the request was held for chooses, and only among their own organisations.
 */
final readonly class OrganizationChoices
{
    public function __construct(
        private LoginStateStore $loginStates,
        private PushedAuthorizationRequestStore $pushedRequests,
        private OrganizationRepository $organizations,
        private ClientRepository $clients,
        private VettedClients $vetted,
    ) {
    }

    /**
     * The page for `$loginState`: null when the handle holds no choice (unknown, spent, expired, or held for anything
     * else), or holds somebody else's, or the person belongs to no organisation any more, which {@see self::resume()}
     * then answers.
     */
    public function describe(#[\SensitiveParameter] string $loginState, UserId $person): ?OrganizationChoicePage
    {
        $held = $loginState === '' ? null : $this->loginStates->get($loginState);
        if ($loginState === '' || $held === null || ! self::isFor($held->organizationChoice, $person)) {
            return null;
        }
        $organizations = $this->organizations->organizationsOf($person);
        if ($organizations === []) {
            return null;
        }
        $client = $held->clientId === null ? null : $this->clients->find($held->clientId);

        return new OrganizationChoicePage(
            $loginState,
            // A name nobody checked is not printed on a sign-in page (docs/design/open-client-registration.md §5.3).
            $client !== null && $this->vetted->isVetted($client->id) ? $client->name : null,
            $organizations,
            $client?->redirectOrigins() ?? [],
        );
    }

    /**
     * The person chose `$organization`: written into the held request, which the browser goes back to.
     *
     * @return OrganizationChosen|ChoiceRefused Where to go; or why not: the handle holds no choice of this person's
     *                                          (`Expired`), or they are not a member of what they sent
     *                                          (`NotAMember`: the page is shown again, with the organisations they
     *                                          have now).
     */
    public function choose(
        #[\SensitiveParameter] string $loginState,
        UserId $person,
        string $organization,
    ): OrganizationChosen|ChoiceRefused {
        $held = $loginState === '' ? null : $this->loginStates->get($loginState);
        $choice = $held?->organizationChoice;
        if ($loginState === '' || $held === null || $choice === null || ! self::isFor($choice, $person)) {
            return ChoiceRefused::Expired;
        }
        try {
            $chosen = OrganizationId::fromString($organization);
        } catch (InvalidValue) {
            return ChoiceRefused::NotAMember;
        }
        if (! $this->organizations->isMember($chosen, $person)) {
            return ChoiceRefused::NotAMember;
        }
        $pushed = $this->pushedRequests->find($choice->pushedRequest);
        if ($pushed === null || $held->clientId === null || ! $pushed->clientId->equals($held->clientId)) {
            return ChoiceRefused::Expired;
        }
        try {
            $resumeAt = LocalPath::fromString($held->nextUrl)->value;
        } catch (InvalidValue) {
            return ChoiceRefused::Expired;
        }

        // Under the same handle: the browser has never seen it, and the request is still to be made. Signed or not,
        // as it came.
        $this->pushedRequests->push(
            $choice->pushedRequest,
            new PushedAuthorizationRequest(
                $pushed->clientId,
                RequestParameters::fromPairs($pushed->parameters)->with('organization', $chosen->value)->pairs(),
                $pushed->signed,
                $pushed->customDomain,
            ),
            LoginState::LIFETIME_SECONDS,
        );
        $this->loginStates->forget($loginState);

        return new OrganizationChosen($resumeAt);
    }

    /**
     * Back to the held request without a choice, for a person who belongs to no organisation any more: the
     * authorization endpoint then refuses it to the application (`access_denied`). Null when there is nothing to go
     * back to.
     */
    public function resume(#[\SensitiveParameter] string $loginState, UserId $person): ?string
    {
        $held = $loginState === '' ? null : $this->loginStates->get($loginState);
        if ($loginState === '' || $held === null || ! self::isFor($held->organizationChoice, $person)) {
            return null;
        }
        $this->loginStates->forget($loginState);

        try {
            return LocalPath::fromString($held->nextUrl)->value;
        } catch (InvalidValue) {
            return null;
        }
    }

    /**
     * What the page answers when its request is gone: where its application starts a sign-in, if the store still
     * remembers which it was (#218, #219).
     */
    public function expired(#[\SensitiveParameter] string $loginState): ?SignInRequestExpired
    {
        return HeldSignInRequest::expired($this->loginStates, $this->clients, $loginState);
    }

    private static function isFor(?OrganizationChoice $choice, UserId $person): bool
    {
        return $choice !== null && $choice->for->equals($person);
    }
}
