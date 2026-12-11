<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\ResourceServer;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;

/**
 * What each client holds on each API, as itself.
 *
 * Written only from the shell, never over HTTP: an endpoint that wrote client grants
 * would let its caller widen its own access, which would make every other permission
 * on this server advisory.
 */
interface ClientGrantRepository
{
    public function find(ClientId $client, ResourceServerId $resourceServer): ?ClientGrant;

    /**
     * Record the grant, replacing whatever the client held on that API. A replacement keeps
     * the first grant's creation date and takes this one's `updatedAt`.
     */
    public function save(ClientGrant $grant): void;

    /**
     * A client's grants, one per API, oldest first. The search is ignored.
     *
     * @return Page<ClientGrant>
     */
    public function forClient(ClientId $client, PageRequest $request): Page;

    /**
     * The grants on an API, one per client, oldest first. The search is ignored.
     *
     * @return Page<ClientGrant>
     */
    public function forResourceServer(ResourceServerId $resourceServer, PageRequest $request): Page;
}
