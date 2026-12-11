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
 * Written from the shell, and over HTTP by a person only, never on a system API
 * (docs/design/client-grants.md): an endpoint a machine could write them through would let
 * its caller widen its own access, which would make every other permission on this server
 * advisory.
 */
interface ClientGrantRepository
{
    public function find(ClientId $client, ResourceServerId $resourceServer): ?ClientGrant;

    /**
     * Read the grant a token is about to be issued under, and hold it until the token is stored: a grant
     * being narrowed or removed waits for that token, so its revocation sees it, and a token asked for
     * while a grant is being written waits for the new grant (docs/design/client-grants.md §7.3). Only
     * inside a transaction, which the lock lasts as long as.
     */
    public function lockForIssuance(ClientId $client, ResourceServerId $resourceServer): ?ClientGrant;

    /**
     * Record the grant, replacing whatever the client held on that API. A replacement keeps
     * the first grant's creation date and takes this one's `updatedAt`.
     */
    public function save(ClientGrant $grant): void;

    /**
     * Remove the client's grant on that API.
     *
     * @return bool Whether there was one.
     */
    public function remove(ClientId $client, ResourceServerId $resourceServer): bool;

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
