<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Clients\VettedClients;
use Clavia\Application\OAuth2\Organization\OrganizationChoices;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Application\Port\PushedAuthorizationRequestStore;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Organization\OrganizationRepository;
use Psr\Container\ContainerInterface;

final class OrganizationChoicesFactory
{
    public function __invoke(ContainerInterface $container): OrganizationChoices
    {
        /** @var LoginStateStore $loginStates */
        $loginStates = $container->get(LoginStateStore::class);
        /** @var PushedAuthorizationRequestStore $pushedRequests */
        $pushedRequests = $container->get(PushedAuthorizationRequestStore::class);
        /** @var OrganizationRepository $organizations */
        $organizations = $container->get(OrganizationRepository::class);
        /** @var ClientRepository $clients */
        $clients = $container->get(ClientRepository::class);
        /** @var VettedClients $vetted */
        $vetted = $container->get(VettedClients::class);

        return new OrganizationChoices($loginStates, $pushedRequests, $organizations, $clients, $vetted);
    }
}
