<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Authorize;

use Clavia\Application\Authentication\EndUser;
use Clavia\Application\Authentication\Mfa\AskForStrongerSignIn;
use Clavia\Application\Authentication\Mfa\StrongerSignInStep;
use Clavia\Application\Authentication\Passkey\OfferPasskey;
use Clavia\Application\Authentication\Sessions;
use Clavia\Application\Connection\ConnectionAccess;
use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\OAuth2\RequestParameters;
use Clavia\Application\Port\ConsentStateStore;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Application\Port\NonceRegistry;
use Clavia\Application\Port\PushedAuthorizationRequestStore;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Authentication\AuthenticationRequirement;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\OrganizationChoice;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Consent\ConsentPolicy;
use Clavia\Domain\Consent\ConsentRepository;
use Clavia\Domain\Consent\PendingConsent;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\OAuth2\AuthorizationCode;
use Clavia\Domain\OAuth2\AuthorizationCodeId;
use Clavia\Domain\OAuth2\AuthorizationCodeRepository;
use Clavia\Domain\OAuth2\LoginHint;
use Clavia\Domain\OAuth2\MaxAge;
use Clavia\Domain\OAuth2\OAuth2Error;
use Clavia\Domain\OAuth2\Prompt;
use Clavia\Domain\OAuth2\PushedAuthorizationRequest;
use Clavia\Domain\OAuth2\UiLocales;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Organization\OrganizationUsage;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Shared\ScopeSet;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * The authorization endpoint (RFC 6749 §3.1, §4.1.1): validate the request, find out
 * who is granting it, and issue a single-use authorization code.
 *
 * The order of the checks is a security property:
 *
 * 1. **The client and its redirect URI, first, with no redirect on failure.** Until
 *    both are trusted there is nowhere safe to send an error; redirecting to an
 *    unregistered URI — even to report a problem — would make this endpoint an open
 *    redirector and hand codes to whoever supplied the URI.
 * 2. **Everything else about the request, reported to the client by redirect**
 *    (§4.1.2.1), `state` included. A signed request object (`request`, RFC 9101) is read
 *    before step 1, and its parameters alone are the request; one that does not verify is
 *    shown, never redirected. A `request_uri` this server did not hand out is refused
 *    (OIDC Core §6.2).
 * 3. **Only then, the user.** Nobody is ever shown a login page for a request that
 *    would be refused anyway: an endpoint that asks for credentials on the strength of
 *    attacker-supplied parameters is a phishing surface. A session established through
 *    a connection the application does not enable counts for nothing here: the person
 *    signs in again, through one it does. So does somebody the client asked to see
 *    again: `prompt=login` or `select_account`, or a sign-in older than `max_age`. And
 *    so does a session whose person is not the one a `login_hint` names (OIDC Core
 *    §3.1.2.1): the request is for that other person, who is asked to sign in with the
 *    field filled — never answered with a code for whoever happens to be signed in.
 *    A person signed in less strongly than `acr_values`, or the application's or the API's
 *    MFA policy, asks (docs/design/mfa-policies.md §5.1) steps up: one more factor on the
 *    second-factor page, and the request is decided again. Someone with no second factor
 *    at all, asked for MFA, sets one up on the way if their address is verified (§5.3), and
 *    someone asked for a passkey who holds none makes one
 *    (docs/design/passkey-policies.md §5.2); anyone else is refused with
 *    `unmet_authentication_requirements`. {@see AskForStrongerSignIn} orders it.
 *    A request for an organisation (`organization`, docs/design/multi-tenancy-organisations.md §5.1) is
 *    then answered only for one of its members; an application that requires one has a request naming
 *    none wait while the person chooses among theirs. Roles are counted with those given there.
 *    A person whose connection offers passkeys and who signed in without one may be offered to
 *    make one first (docs/design/passkey-policies.md §5.4), once in a while.
 * 4. **Then their consent**, when {@see ConsentPolicy} says the request has to be put to
 *    them: the request goes on hold, and the browser to the consent screen.
 *
 * With `prompt=none` nothing may be shown: where step 3 or 4 would show a page, the
 * client is told `login_required`, `interaction_required` (a step-up) or `consent_required`
 * instead (OIDC Core §3.1.2.6).
 */
final readonly class Authorize
{
    /**
     * @param positive-int $codeLifetimeSeconds
     * @param positive-int $nonceLifetimeSeconds How long a used nonce is remembered: at least as long as a
     *                                           code carrying it, then an ID token minted from that code,
     *                                           remain valid.
     * @param positive-int $parLifetimeSeconds   How long a request object sent by value is held, as a pushed
     *                                           request is (`CLAVIA_PAR_LIFETIME`).
     */
    public function __construct(
        private AuthorizationRequestRules $rules,
        private AuthorizationCodeRepository $codes,
        private LoginStateStore $loginStates,
        private NonceRegistry $nonces,
        private RoleRepository $roles,
        private UserRepository $users,
        private ConsentRepository $consents,
        private ConsentStateStore $consentStates,
        private ConnectionAccess $connections,
        private Sessions $sessions,
        private PushedAuthorizationRequestStore $pushedRequests,
        private AskForStrongerSignIn $strongerSignIn,
        private OfferPasskey $offerPasskey,
        private SecretGenerator $secrets,
        private RandomSource $random,
        private Clock $clock,
        private int $codeLifetimeSeconds,
        private int $nonceLifetimeSeconds,
        private ReadRequestObject $requestObjects,
        private int $parLifetimeSeconds,
        private OrganizationRepository $organizations,
        private CurrentHosts $tenant,
    ) {
    }

    /**
     * @throws OAuth2Error When the client or the redirect URI cannot be trusted. Answer locally;
     *                     never redirect.
     */
    public function __invoke(AuthorizationRequest $request): AuthorizationOutcome
    {
        [$request, $pushed, $signed] = $this->readByReference($request);
        $byValue = $pushed === null && $request->parameters->get('request') !== null;
        if ($byValue) {
            [$request, $pushed] = $this->readByValue($request);
            $signed = true;
        }
        $parameters = $request->parameters;

        $client = $this->rules->client($parameters);
        if ($client->requiresSignedRequestObject && ! $signed) {
            // RFC 9101 §10.5: this client's requests come signed. The redirect URI came unsigned, so it
            // is not trusted to carry the refusal: it is shown, never redirected.
            throw OAuth2Error::invalidRequest(
                'This client must send its authorization requests as a signed request object.',
            );
        }
        $redirectUri = $this->rules->redirectUri($parameters, $client);

        // `state` is only echoed when it is unambiguous.
        $state = $parameters->isRepeated('state') ? null : $parameters->get('state');

        try {
            if ($client->requiresPushedAuthorizationRequests && ($pushed === null || $byValue)) {
                // RFC 9126 §6: this client's requests come pushed, or not at all; a request object sent
                // by value is signed, but it was not pushed.
                throw OAuth2Error::invalidRequest('This client must push its authorization requests to /oauth2/par.');
            }
            AuthorizationRequestRules::refuseRequestUri($parameters);
            [$scope, $target, $organization] = $this->rules->validate($parameters, $client);
            $nonce = $this->rules->nonce($parameters, $client, $scope);
            $challenge = AuthorizationRequestRules::challenge($parameters, $client, $nonce);
            $prompt = Prompt::fromParameter($parameters->get('prompt'));
            $maxAge = MaxAge::fromParameter($parameters->get('max_age'));
            $requirement = AuthorizationRequestRules::requirement($parameters);
            $dpopKey = AuthorizationRequestRules::dpopKey($parameters);
        } catch (OAuth2Error $refusal) {
            return new RequestRefused($redirectUri, $refusal, $state);
        }
        // The application's and the API's MFA policies put a floor under `acr_values`.
        $requirement = $requirement
            ->withMinimum($client->mfaPolicy->level())
            ->withMinimum($target?->mfaPolicy->level());

        $endUser = $request->endUser;
        $session = $endUser?->session;
        if ($session !== null && ! $this->connections->allows($client, $session->connection)) {
            $endUser = null;
        }
        if ($endUser !== null && $this->mustBeSeenAgain($endUser, $prompt, $maxAge)) {
            $endUser = null;
        }
        if ($endUser !== null && ! $this->isWhoTheHintNames($endUser, self::loginHint($request))) {
            $endUser = null;
        }
        if ($endUser === null) {
            if ($prompt->forbidsInteraction()) {
                return new RequestRefused(
                    $redirectUri,
                    OAuth2Error::loginRequired("The person must sign in, and 'prompt=none' forbids asking."),
                    $state,
                );
            }

            // The sign-in about to happen satisfies `login`, `select_account` and
            // `max_age=0`; the request the browser returns to must not ask for them again,
            // or it would ask forever. Every other value stays.
            $resumed = $parameters->with('prompt', $prompt->without(Prompt::LOGIN, Prompt::SELECT_ACCOUNT));
            if ($maxAge?->isZero() === true) {
                $resumed = $resumed->with('max_age', null);
            }
            // The hint has done its work: it is on the login state, and fills the form. Whoever signs in is
            // who the request goes on as, even somebody else than it named, so the request comes back
            // without it — or a person who chose another account would be asked again, forever.
            $resumed = $resumed->with('login_hint', null);
            $handle = $this->secrets->token();
            $returnTo = $this->resume($request, $resumed, $client, $pushed);
            $this->loginStates->put(
                $handle,
                new LoginState($returnTo, $client->id, self::uiLocales($request), self::loginHint($request)),
            );

            return new LoginRequired($handle);
        }

        if (! $requirement->isMetBy($endUser->session->methods ?? [])) {
            return $this->stepUp($request, $endUser, $client, $redirectUri, $state, $requirement, $prompt, $pushed);
        }

        // The organisation, now that the person is known (docs/design/multi-tenancy-organisations.md §5.1, step 3):
        // only a member is answered for one; an application requiring one has the person choose among theirs.
        if ($organization !== null && ! $this->organizations->isMember($organization->id, $endUser->userId)) {
            return new RequestRefused(
                $redirectUri,
                OAuth2Error::accessDenied('You are not a member of this organization.'),
                $state,
            );
        }
        if ($organization === null && $client->organizationUsage === OrganizationUsage::Require) {
            return $this->chooseOrganization($request, $endUser, $client, $redirectUri, $state, $prompt, $pushed);
        }

        // On an API that enforces roles, somebody holding nothing there is refused now —
        // the first point where both the API and the person are known — rather than given
        // a code for a token that would fail every call with nothing to say why. What they
        // do hold is applied at redemption, where roles are read again.
        if (
            $target !== null
            && $target->enforcePolicies
            && $this->roles->permissionsHeld($endUser->userId, $target->id, $organization?->id)->isEmpty()
        ) {
            return new RequestRefused(
                $redirectUri,
                OAuth2Error::accessDenied('Your account holds no permission on this API.'),
                $state,
            );
        }

        // A passkey offered to somebody who signed in without one, where their connection says so
        // (docs/design/passkey-policies.md §5.4): before consent, so that the person decides it once,
        // and never where nothing may be shown. Whatever they decide, the request comes back here.
        $session = $endUser->session;
        if ($session !== null && ! $prompt->forbidsInteraction() && $this->offerPasskey->isDue($session)) {
            return new PasskeyOffered($this->offerPasskey->hold(
                $session,
                $this->resume($request, $request->parameters, $client, $pushed),
                $client->id,
                self::uiLocales($request),
            ));
        }

        $given = $this->consents->find($endUser->userId, $client->id, $target?->id, $organization?->id);
        if (ConsentPolicy::mustAsk($client, $target, $prompt, $scope, $given)) {
            if ($prompt->forbidsInteraction()) {
                return new RequestRefused(
                    $redirectUri,
                    OAuth2Error::consentRequired("The request needs consent, and 'prompt=none' forbids asking."),
                    $state,
                );
            }

            return $this->holdForConsent(
                $request,
                $endUser,
                $client,
                $redirectUri,
                $state,
                $scope,
                $target,
                $prompt,
                $pushed,
                $organization?->id,
            );
        }

        // A pushed request yields one code (RFC 9126 §4); spent now, atomically, like the nonce.
        if ($pushed !== null && ! $this->pushedRequests->spend($pushed)) {
            return new RequestRefused(
                $redirectUri,
                OAuth2Error::invalidRequest("The 'request_uri' has already been used."),
                $state,
            );
        }

        // Spent only now that a code is about to exist; atomic, so of two concurrent
        // requests carrying it only one gets a code.
        if ($nonce !== null && ! $this->nonces->claim($client->id, $nonce, $this->nonceLifetimeSeconds)) {
            return new RequestRefused($redirectUri, AuthorizationRequestRules::nonceReplayed(), $state);
        }

        $code = $this->secrets->token();
        $this->codes->add(AuthorizationCode::issue(
            AuthorizationCodeId::generate($this->random),
            Digest::of($code),
            $client->id,
            $endUser->userId,
            $redirectUri,
            $scope,
            $challenge,
            $target?->identifier,
            $nonce,
            $endUser->authentication(),
            $this->clock->now(),
            $this->codeLifetimeSeconds,
            $dpopKey,
            $organization?->id,
            // Each host is an issuer of its own: the code is redeemed at this one's token endpoint alone.
            $this->tenant->hosts()->customDomain,
        ));
        // With a code in hand the application is about to hold a session of its own on the
        // strength of this one; when this one ends, it is told (Back-Channel Logout 1.0).
        if ($endUser->session !== null) {
            $this->sessions->recordClient($endUser->session, $client->id);
        }

        return new CodeIssued($redirectUri, $code, $state);
    }

    /**
     * A request by reference (RFC 9126 §4): the parameters it pushed replace the query, which
     * carries only `client_id` — required, and the pushing client's — and `request_uri`. Anything
     * else in the query is ignored, as RFC 9101 §5 has the parameters of a request object win.
     * A `request_uri` this server did not hand out is left for the rules to refuse
     * (`request_uri_not_supported`).
     *
     * @return array{AuthorizationRequest, string|null, bool} The request to decide, the pushed request's
     *                                                       handle when there is one, and whether it came
     *                                                       signed (RFC 9101).
     *
     * @throws OAuth2Error When the `request_uri` is unknown, expired or another client's: there is
     *                     then no redirect URI to trust, so it is shown, never redirected.
     */
    private function readByReference(AuthorizationRequest $request): array
    {
        $query = $request->parameters;
        $requestUri = $query->get('request_uri');
        $handle = $requestUri === null || $query->isRepeated('request_uri')
            ? null
            : PushedAuthorizationRequest::handleOf($requestUri);
        if ($handle === null || $handle === '') {
            return [$request, null, false];
        }

        $client = $this->rules->client($query);
        $pushed = $this->pushedRequests->find($handle);
        if (
            $pushed === null
            || ! $pushed->clientId->equals($client->id)
            || ! $pushed->wasPushedOn($this->tenant->hosts()->customDomain)
        ) {
            throw OAuth2Error::invalidRequest("The 'request_uri' is unknown, has expired, or is another client's.");
        }

        return [$request->withParameters(RequestParameters::fromPairs($pushed->parameters)), $handle, $pushed->signed];
    }

    /**
     * A signed request object sent by value (RFC 9101 §5.1, OpenID Connect Core §6.1;
     * docs/design/signed-authorization-requests.md §5.4): read by {@see ReadRequestObject}, its parameters
     * alone are the request. It is then held as a pushed request would be, signed, for as long as one, so
     * the endpoint goes on as if it had come by `request_uri`: every hold and resumption goes by reference,
     * and the request keeps its signature through them.
     *
     * @return array{AuthorizationRequest, string} The request to decide, and the handle it is held under.
     *
     * @throws OAuth2Error When the object does not stand (`invalid_request_object`): until it verifies, its
     *                     `redirect_uri` is somebody's claim, and the outer one is to be ignored, so the
     *                     refusal is shown, never redirected.
     */
    private function readByValue(AuthorizationRequest $request): array
    {
        $client = $this->rules->client($request->parameters);
        $parameters = ($this->requestObjects)($request->parameters, $client, $request->clientAddress);
        $handle = $this->secrets->token();
        $this->pushedRequests->push(
            $handle,
            new PushedAuthorizationRequest(
                $client->id,
                $parameters->pairs(),
                true,
                $this->tenant->hosts()->customDomain,
            ),
            $this->parLifetimeSeconds,
        );

        return [$request->withParameters($parameters), $handle];
    }

    /**
     * Where the browser comes back to make this request again, after it signed in, consented or
     * stepped up. A pushed request comes back pushed again — by reference, its parameters never in
     * the address bar — under a new handle that lives as long as the login state holding it; the
     * one it came under is spent, so it yields no second request. Whether it came signed goes with it.
     *
     * @param string|null $pushed The handle of the pushed request this is, if it is one.
     */
    private function resume(
        AuthorizationRequest $request,
        RequestParameters $parameters,
        Client $client,
        ?string $pushed,
    ): string {
        if ($pushed === null) {
            return $request->resumption($parameters);
        }

        return $this->holdPushed($request, $parameters, $client, $pushed)[0];
    }

    /**
     * A pushed request held again under a new handle, the one it came under spent: where the browser comes back to,
     * and the new handle.
     *
     * @return array{string, non-empty-string}
     */
    private function holdPushed(
        AuthorizationRequest $request,
        RequestParameters $parameters,
        Client $client,
        string $pushed,
    ): array {
        // A signed request comes back signed (RFC 9101): its client may be required to sign.
        $signed = $this->pushedRequests->find($pushed)->signed ?? false;
        $_ = $this->pushedRequests->spend($pushed);
        $handle = $this->secrets->token();
        $this->pushedRequests->push(
            $handle,
            new PushedAuthorizationRequest(
                $client->id,
                $parameters->pairs(),
                $signed,
                $this->tenant->hosts()->customDomain,
            ),
            LoginState::LIFETIME_SECONDS,
        );

        return [$request->byReference($client->id, PushedAuthorizationRequest::uriFor($handle)), $handle];
    }

    /**
     * Whether the person behind the request has to sign in again although they are
     * signed in: the client asked to see them (`prompt=login`, `select_account`), or their
     * sign-in is older than `max_age` — or of an unknown time, which no `max_age` accepts.
     */
    private function mustBeSeenAgain(EndUser $endUser, Prompt $prompt, ?MaxAge $maxAge): bool
    {
        return $prompt->demandsSignIn()
            || ($maxAge?->isExceededBy($endUser->session?->authenticatedAt, $this->clock->now()) ?? false);
    }

    /**
     * Whether the person signed in is the one the request's `login_hint` names. No usable hint names
     * nobody in particular, so the session stands; a person who can no longer be found is nobody it names.
     */
    private function isWhoTheHintNames(EndUser $endUser, ?LoginHint $hint): bool
    {
        if ($hint === null) {
            return true;
        }
        $user = $this->users->find($endUser->userId);

        return $user !== null && $hint->names($user->email);
    }

    /**
     * A signed-in person who falls short of the requirement: asked for one more factor, unless
     * nothing may be shown, or nothing they hold would be enough. The request is resumed as it
     * is, `acr_values` included, so the endpoint decides again once the session is raised.
     */
    private function stepUp(
        AuthorizationRequest $request,
        EndUser $endUser,
        Client $client,
        string $redirectUri,
        ?string $state,
        AuthenticationRequirement $requirement,
        Prompt $prompt,
        ?string $pushed,
    ): StepUpRequired|EnrolmentRequired|PasskeySetupRequired|RequestRefused {
        if ($prompt->forbidsInteraction()) {
            return new RequestRefused(
                $redirectUri,
                OAuth2Error::interactionRequired("The sign-in must be stronger, and 'prompt=none' forbids asking."),
                $state,
            );
        }

        // Without a session (the development auto-login) there is nothing to raise.
        $session = $endUser->session;
        $way = $session === null ? null : ($this->strongerSignIn)(
            $session,
            $requirement,
            $this->resume($request, $request->parameters, $client, $pushed),
            $client->id,
            self::uiLocales($request),
        );
        if ($way !== null) {
            return match ($way->step) {
                StrongerSignInStep::StepUp => new StepUpRequired($way->handle),
                StrongerSignInStep::Enrolment => new EnrolmentRequired($way->handle),
                StrongerSignInStep::PasskeySetup => new PasskeySetupRequired($way->handle),
            };
        }

        return new RequestRefused(
            $redirectUri,
            OAuth2Error::unmetAuthenticationRequirements('The person cannot sign in as strongly as the request asks.'),
            $state,
        );
    }

    /**
     * Put the request on hold behind a fresh handle, for the consent screen to show and
     * decide. Allowing sends the browser back to the request — without the `consent` it
     * may have prompted for, which has then been given, or it would ask forever.
     */
    private function holdForConsent(
        AuthorizationRequest $request,
        EndUser $endUser,
        Client $client,
        string $redirectUri,
        ?string $state,
        ScopeSet $scope,
        ?ResourceServer $target,
        Prompt $prompt,
        ?string $pushed,
        ?OrganizationId $organization,
    ): ConsentRequired {
        $handle = $this->secrets->token();
        $this->consentStates->park($handle, new PendingConsent(
            $this->resume(
                $request,
                $request->parameters->with('prompt', $prompt->without(Prompt::CONSENT)),
                $client,
                $pushed,
            ),
            $redirectUri,
            $state,
            $endUser->userId,
            $client->id,
            $scope,
            $target?->id,
            self::uiLocales($request),
            $organization,
        ));

        return new ConsentRequired($handle);
    }

    /**
     * The application requires an organisation and the request named none (docs/design/multi-tenancy-organisations.md
     * §5.1, step 3): the person chooses among theirs. Somebody who belongs to none is refused, and so is a request
     * that may show nothing (`prompt=none`), since a choice is an interaction (OIDC Core §3.1.2.6).
     *
     * The request is held as a pushed request, a request that was not pushed included, so that the choice can be
     * written into its parameters under a handle the browser never saw, and the request then comes back by reference,
     * whether or not it was signed (see {@see self::resume()}).
     */
    private function chooseOrganization(
        AuthorizationRequest $request,
        EndUser $endUser,
        Client $client,
        string $redirectUri,
        ?string $state,
        Prompt $prompt,
        ?string $pushed,
    ): AuthorizationOutcome {
        if ($this->organizations->organizationsOf($endUser->userId) === []) {
            return new RequestRefused(
                $redirectUri,
                OAuth2Error::accessDenied('This application is used within an organization, and you belong to none.'),
                $state,
            );
        }
        if ($prompt->forbidsInteraction()) {
            return new RequestRefused(
                $redirectUri,
                OAuth2Error::interactionRequired(
                    "The person must choose an organization, and 'prompt=none' forbids asking.",
                ),
                $state,
            );
        }

        if ($pushed === null) {
            $held = $this->secrets->token();
            $this->pushedRequests->push(
                $held,
                new PushedAuthorizationRequest(
                    $client->id,
                    $request->parameters->pairs(),
                    false,
                    $this->tenant->hosts()->customDomain,
                ),
                LoginState::LIFETIME_SECONDS,
            );
            $returnTo = $request->byReference($client->id, PushedAuthorizationRequest::uriFor($held));
        } else {
            [$returnTo, $held] = $this->holdPushed($request, $request->parameters, $client, $pushed);
        }
        $handle = $this->secrets->token();
        $this->loginStates->put($handle, new LoginState(
            $returnTo,
            $client->id,
            self::uiLocales($request),
            organizationChoice: new OrganizationChoice($endUser->userId, $held),
        ));

        return new OrganizationChoiceRequired($handle);
    }

    /**
     * The languages the request asks its pages in (OpenID Connect Core §3.1.2.1), recorded where it is held
     * so the pages it goes through can read them; a pushed request's own, since its parameters are the
     * request's here. A hint: whatever it says, nothing is refused for it.
     */
    private static function uiLocales(AuthorizationRequest $request): UiLocales
    {
        return UiLocales::fromString($request->parameters->get('ui_locales'));
    }

    /**
     * The address the request suggests the person will sign in with (OpenID Connect Core §3.1.2.1), recorded
     * with the request so the form it leads to starts filled in. A hint like the languages: a value this
     * server cannot use is dropped, and nothing is ever refused for it.
     */
    private static function loginHint(AuthorizationRequest $request): ?LoginHint
    {
        return LoginHint::fromString($request->parameters->get('login_hint'));
    }
}
