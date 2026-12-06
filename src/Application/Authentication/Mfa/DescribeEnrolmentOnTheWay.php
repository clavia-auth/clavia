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
use Clavia\Application\Authentication\SignIn\HeldSignInRequest;
use Clavia\Application\Authentication\SignIn\SignInRequestExpired;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Domain\Authentication\LocalPath;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Shared\InvalidValue;

/**
 * The held request an enrolment page came from, if its handle is live: to say who asks for a
 * second factor, and — {@see self::resume()} — to go back to it once one is set up.
 */
final readonly class DescribeEnrolmentOnTheWay
{
    public function __construct(
        private LoginStateStore $loginStates,
        private ClientRepository $clients,
        private VettedClients $vetted,
    ) {
    }

    /** Null for no handle, or one that is unknown, spent or expired. */
    public function __invoke(#[\SensitiveParameter] ?string $loginState): ?EnrolmentOnTheWay
    {
        $held = $loginState === null || $loginState === '' ? null : $this->loginStates->get($loginState);
        if ($loginState === null || $loginState === '' || $held === null) {
            return null;
        }
        $client = $held->clientId === null ? null : $this->clients->find($held->clientId);

        return new EnrolmentOnTheWay(
            $loginState,
            // A name nobody checked is not printed on a sign-in page (docs/design/open-client-registration.md §5.3).
            $client !== null && $this->vetted->isVetted($client->id) ? $client->name : null,
            $client?->redirectOrigins() ?? [],
            $held->passkeySetup,
            $client?->id,
        );
    }

    /**
     * What a page opened for `$loginState` answers when that request is gone: where its application
     * starts a sign-in, if the store still remembers which it was (#218, #219). Null while the request
     * is there, or when the page names none.
     */
    public function expired(#[\SensitiveParameter] ?string $loginState): ?SignInRequestExpired
    {
        return HeldSignInRequest::expired($this->loginStates, $this->clients, $loginState);
    }

    /**
     * Where to send the browser back to: the held request, claimed so the handle works once, and
     * validated again as a local path. Null when there is nothing to go back to.
     */
    public function resume(#[\SensitiveParameter] ?string $loginState): ?string
    {
        $held = $loginState === null || $loginState === '' ? null : $this->loginStates->get($loginState);
        if ($loginState === null || $loginState === '' || $held === null) {
            return null;
        }
        $this->loginStates->forget($loginState);

        try {
            return LocalPath::fromString($held->nextUrl)->value;
        } catch (InvalidValue) {
            return null;
        }
    }
}
