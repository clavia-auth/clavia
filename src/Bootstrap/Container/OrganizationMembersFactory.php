<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\Organizations\OrganizationMembers;
use Clavia\Application\Management\Users\ReadUsers;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class OrganizationMembersFactory
{
    public function __invoke(ContainerInterface $container): OrganizationMembers
    {
        /** @var OrganizationRepository $organizations */
        $organizations = $container->get(OrganizationRepository::class);
        /** @var UserRepository $users */
        $users = $container->get(UserRepository::class);
        /** @var ReadUsers $readUsers */
        $readUsers = $container->get(ReadUsers::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);

        return new OrganizationMembers($organizations, $users, $readUsers, $transactions, $clock, $events);
    }
}
