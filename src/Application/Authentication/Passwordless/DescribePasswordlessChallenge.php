<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Passwordless;

use Clavia\Application\Clients\VettedClients;
use Clavia\Application\Port\PasswordlessChallengeStore;
use Clavia\Domain\Authentication\PasswordlessChallenge;
use Clavia\Domain\Authentication\PasswordlessMode;
use Clavia\Domain\Client\ClientRepository;

/**
 * What the code page or the link's confirmation page shows, before anything is spent.
 */
final readonly class DescribePasswordlessChallenge
{
    public function __construct(
        private PasswordlessChallengeStore $challenges,
        private ClientRepository $clients,
        private VettedClients $vetted,
    ) {
    }

    /**
     * @param string|null $handle The code challenge's cookie, or the link's token.
     *
     * @return PasswordlessPrompt|null Null when the handle names no pending challenge of that mode.
     */
    public function __invoke(#[\SensitiveParameter] ?string $handle, PasswordlessMode $mode): ?PasswordlessPrompt
    {
        $challenge = $handle === null || $handle === '' ? null : $this->challenges->find($handle);

        return $challenge === null || $challenge->mode !== $mode ? null : $this->prompt($challenge);
    }

    public function prompt(PasswordlessChallenge $challenge): PasswordlessPrompt
    {
        $client = $challenge->clientId === null ? null : $this->clients->find($challenge->clientId);
        // Named only when an operator, or an initial access token, vouched for it: a link's page is where a
        // person decides to sign in, and a name nobody checked there would be a phishing page's.
        $named = $client !== null && $client->name !== '' && $this->vetted->isVetted($client->id);

        return new PasswordlessPrompt(
            $challenge->email,
            $client?->redirectOrigins() ?? [],
            $named ? $client->name : null,
            $challenge->loginState,
        );
    }
}
