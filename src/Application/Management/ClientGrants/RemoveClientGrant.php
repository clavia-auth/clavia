<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ClientGrants;

use Clavia\Application\Management\Caller\ManagementCaller;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\PersonRequired;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\Event\ClientAccessRevoked;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\ResourceServer\SystemApiProtected;
use Clavia\Domain\Shared\Clock;

/**
 * `DELETE /api/v1/clients/{client_id}/grants/{resource_server_id}` (docs/design/client-grants.md §5.2): a
 * machine client may no longer ask an API for anything, as itself, from its next request on.
 *
 * The same guards as {@see SetClientGrant}: a person only, never a system API. The tokens the client holds
 * there are revoked, so switching a client off means off now for every token this server can recall.
 *
 * And `DELETE /api/v1/clients/{client_id}/user-grants/{resource_server_id}` (docs/design/user-grants.md §5.3):
 * the application may no longer act for people there, once the API admits only granted applications; the
 * tokens it holds there for people are then revoked.
 */
final readonly class RemoveClientGrant
{
    public function __construct(
        private ClientRepository $clients,
        private GrantClientAccess $access,
        private ResourceServerRepository $resourceServers,
        private ClientGrantRepository $grants,
        private Clock $clock,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws PersonRequired     When the caller is a machine client acting as itself.
     * @throws NotFound           When the client, the API or the grant does not exist.
     * @throws SystemApiProtected When the API is a system one.
     */
    public function __invoke(
        ManagementCaller $caller,
        ClientId $client,
        ResourceServerId $resourceServer,
        SubjectType $subject = SubjectType::Client,
    ): void {
        if ($caller->userId === null) {
            throw PersonRequired::toWriteClientGrants();
        }
        if ($this->clients->find($client) === null) {
            throw NotFound::of('client');
        }
        $api = $this->resourceServers->find($resourceServer) ?? throw NotFound::of('API');
        if ($api->isSystem) {
            throw SystemApiProtected::grants($api, $subject);
        }
        $grant = $this->grants->find($client, $api->id, $subject) ?? throw NotFound::of('client grant');

        $this->transactions->transactional(function () use ($client, $api, $grant, $subject): void {
            $this->grants->remove($client, $api->id, $subject);
            $this->access->withdrawTokens($client, $api, $subject, $this->clock->now());
            $this->events->dispatch(
                new ClientAccessRevoked($client, $api->id, $api->identifier, $grant->scopes, $subject),
            );
        });
    }
}
