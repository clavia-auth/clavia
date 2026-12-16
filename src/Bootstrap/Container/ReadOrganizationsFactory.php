<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\Organizations\ReadOrganizations;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\OrganizationRepository;
use Psr\Container\ContainerInterface;

final class ReadOrganizationsFactory
{
    public function __invoke(ContainerInterface $container): ReadOrganizations
    {
        /** @var OrganizationRepository $organizations */
        $organizations = $container->get(OrganizationRepository::class);
        /** @var UserRepository $users */
        $users = $container->get(UserRepository::class);

        return new ReadOrganizations($organizations, $users);
    }
}
