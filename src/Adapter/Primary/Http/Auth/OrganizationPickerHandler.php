<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Shared\Message;
use Clavia\Adapter\Primary\Http\Shared\RequestCookies;
use Clavia\Adapter\Primary\Http\Shared\RequestParameterReader;
use Clavia\Application\Authentication\EndUser;
use Clavia\Application\Authentication\RequireSignIn;
use Clavia\Application\Authentication\ResolveEndUser;
use Clavia\Application\OAuth2\Organization\ChoiceRefused;
use Clavia\Application\OAuth2\Organization\OrganizationChoices;
use Clavia\Application\OAuth2\Organization\OrganizationChosen;
use Clavia\Domain\Authentication\LocalPath;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET|POST /auth/organization`: the organisation picker (docs/design/multi-tenancy-organisations.md §5.1, step 3).
 *
 * Reached only from `/oauth2/authorize`, which holds the request and sends the browser here with its handle as
 * `state`, when the application requires an organisation and the request named none. The person must be the one it
 * was held for, signed in again if their session ended meanwhile. The choice is a `POST` carrying the CSRF token; one
 * without it shows the page again, the request still held. A person who belongs to no organisation any more goes
 * back to the request, which the authorization endpoint then refuses to the application.
 */
final readonly class OrganizationPickerHandler implements RequestHandlerInterface
{
    public function __construct(
        private ResolveEndUser $resolveEndUser,
        private RequireSignIn $requireSignIn,
        private OrganizationChoices $choices,
        private AuthPageResponder $responder,
        private AuthCookies $cookies,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $isPost = $request->getMethod() === RequestMethodInterface::METHOD_POST;
        $form = RequestParameterReader::form($request);
        $state = ($isPost ? $form->get('state') : RequestParameterReader::query($request)->get('state')) ?? '';

        $endUser = ($this->resolveEndUser)(RequestCookies::first($request, $this->cookies->sessionCookieName));
        if ($endUser === null) {
            return $this->signInFirst($state);
        }
        if (! $isPost) {
            return $this->page($request, $state, $endUser);
        }
        if (! CsrfToken::isValid($request, $form->get('csrf_token'))) {
            return $this->page(
                $request,
                $state,
                $endUser,
                Message::of(LoginPages::EXPIRED_FORM),
                StatusCodeInterface::STATUS_BAD_REQUEST,
            );
        }

        $outcome = $this->choices->choose($state, $endUser->userId, $form->get('organization') ?? '');

        return match (true) {
            $outcome instanceof OrganizationChosen => $this->responder->redirect($outcome->resumeAt),
            $outcome === ChoiceRefused::NotAMember => $this->page(
                $request,
                $state,
                $endUser,
                Message::of('organization.error.not_a_member'),
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            ),
            default => $this->gone($request, $state),
        };
    }

    private function page(
        ServerRequestInterface $request,
        string $state,
        EndUser $endUser,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): ResponseInterface {
        $choice = $this->choices->describe($state, $endUser->userId);
        if ($choice !== null) {
            return $this->responder->page($request, OrganizationPages::choice($choice, $error, $status));
        }
        // No organisation left to choose: back to the request, which the application is then told about.
        $resumeAt = $this->choices->resume($state, $endUser->userId);

        return $resumeAt === null ? $this->gone($request, $state) : $this->responder->redirect($resumeAt);
    }

    /**
     * The handle holds no choice of this person's: gone, and its application is where to start again; or never one,
     * and there is nothing to choose for.
     */
    private function gone(ServerRequestInterface $request, string $state): ResponseInterface
    {
        $expired = $this->choices->expired($state);

        return $expired === null
            ? $this->responder->page($request, LoginPages::expired())
            : $this->responder->expired($request, $expired);
    }

    /** Nobody is signed in: sign in first, then come back to this very page. */
    private function signInFirst(string $state): ResponseInterface
    {
        $here = $state === '' ? OrganizationPages::PATH : OrganizationPages::address($state);
        $loginState = ($this->requireSignIn)(LocalPath::fromString($here));

        return $this->responder->redirect(
            '/auth/login?' . http_build_query(['state' => $loginState], '', '&', PHP_QUERY_RFC3986),
        );
    }
}
