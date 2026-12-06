<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Clients;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\Registration\ClientRegistrationRepository;
use Clavia\Domain\ResourceServer\ResourceServer;

/**
 * Whether anybody vouched for a client (docs/design/open-client-registration.md §4): an operator's
 * client and one an initial access token let in are vetted; one that registered itself with no token
 * is not. The one question the authorization endpoint, the grants, the consent screen and the branding
 * ask, so none of them reads registrations itself.
 */
final readonly class VettedClients
{
    public function __construct(private ClientRegistrationRepository $registrations)
    {
    }

    public function isVetted(ClientId $client): bool
    {
        return $this->registrations->find($client)?->access->isVetted() ?? true;
    }

    /**
     * Whether the client may hold tokens for `$api`: always without an API, or when vetted; an unvetted
     * one only where the API accepts clients that registered themselves.
     */
    public function mayReach(ClientId $client, ?ResourceServer $api): bool
    {
        return $api === null || $api->accepts($this->registrations->find($client));
    }
}
