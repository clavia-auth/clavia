<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ClientGrants;

use Clavia\Application\Management\NotFound;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;

/**
 * `GET /api/v1/clients/{client_id}/grants` and `GET /api/v1/resource-servers/{resource_server_id}/grants`:
 * what machine clients may ask APIs for, as themselves, seen from either side (docs/design/client-grants.md
 * §5.3). Grants on system APIs are listed too: a client that holds the Management API should not look
 * powerless. The `user-grants` routes read the user grants the same way (docs/design/user-grants.md §6).
 */
final readonly class ReadClientGrants
{
    public function __construct(
        private ClientRepository $clients,
        private ResourceServerRepository $resourceServers,
        private ClientGrantRepository $grants,
    ) {
    }

    /**
     * A client's grants. A client that no longer uses client credentials keeps its grants, unused, and they
     * are listed.
     *
     * @return Page<DescribedClientGrant>
     *
     * @throws NotFound When the client does not exist.
     */
    public function ofClient(
        ClientId $client,
        PageRequest $request,
        SubjectType $subject = SubjectType::Client,
    ): Page {
        if ($this->clients->find($client) === null) {
            throw NotFound::of('client');
        }

        /** @var array<string, ResourceServer|null> $apis */
        $apis = [];

        return $this->describe(
            $this->grants->forClient($client, $subject, $request),
            function (ResourceServerId $id) use (&$apis): ?ResourceServer {
                return $apis[$id->value] ??= $this->resourceServers->find($id);
            },
        );
    }

    /**
     * The grants on an API.
     *
     * @return Page<DescribedClientGrant>
     *
     * @throws NotFound When the API does not exist.
     */
    public function onResourceServer(
        ResourceServerId $resourceServer,
        PageRequest $request,
        SubjectType $subject = SubjectType::Client,
    ): Page {
        $api = $this->resourceServers->find($resourceServer) ?? throw NotFound::of('API');

        return $this->describe(
            $this->grants->forResourceServer($resourceServer, $subject, $request),
            static fn (): ResourceServer => $api,
        );
    }

    /**
     * @param Page<ClientGrant>                            $grants
     * @param callable(ResourceServerId): ?ResourceServer $api
     *
     * @return Page<DescribedClientGrant>
     */
    private function describe(Page $grants, callable $api): Page
    {
        $described = [];
        foreach ($grants->items as $grant) {
            // An API deleted since the page was read takes its grants with it.
            $resourceServer = $api($grant->resourceServerId);
            if ($resourceServer instanceof ResourceServer) {
                $described[] = new DescribedClientGrant($grant, $resourceServer);
            }
        }

        return new Page($described, $grants->total, $grants->request);
    }
}
