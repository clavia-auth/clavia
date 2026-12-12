<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Provisioning;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\ResourceServers\WithdrawUngrantedTokens;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\ResourceServer\Event\ResourceServerChanged;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\Audience;

/**
 * Choose which applications may act for people on an API: `clavia apis:user-access`
 * (docs/design/user-grants.md §5.5). The shell's, so system APIs included, which the Management API
 * refuses. Switching to `granted` revokes the tokens held there for people by applications without a
 * user grant, as over HTTP.
 */
final readonly class ChooseUserAccess
{
    public function __construct(
        private ResourceServerRepository $resourceServers,
        private TransactionManager $transactions,
        private WithdrawUngrantedTokens $withdraw,
        private DomainEvents $events,
    ) {
    }

    /**
     * @return int How many tokens were revoked.
     *
     * @throws NotFound When no API has the identifier.
     */
    public function __invoke(Audience $identifier, UserAccess $access): int
    {
        $api = $this->resourceServers->findByIdentifier($identifier) ?? throw NotFound::of('API');
        if ($api->userAccess === $access) {
            return 0;
        }

        return $this->transactions->transactional(function () use ($api, $access): int {
            $switched = $api->withUserAccess($access);
            $this->resourceServers->save($switched);
            $revoked = $access === UserAccess::Granted ? ($this->withdraw)($switched) : 0;
            $this->events->dispatch(new ResourceServerChanged($switched->id, ['user_access']));

            return $revoked;
        });
    }
}
