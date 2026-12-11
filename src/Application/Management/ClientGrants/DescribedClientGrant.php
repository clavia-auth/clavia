<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ClientGrants;

use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\Shared\ScopeSet;

/**
 * A client grant with the API it is on: what a reader needs to know which audience to ask for, whether
 * the grant can be written over HTTP (not on a system API), and what a token can carry now.
 */
final readonly class DescribedClientGrant
{
    public function __construct(
        public ClientGrant $grant,
        public ResourceServer $resourceServer,
    ) {
    }

    /** The granted scopes the API still defines: what a token can carry now. */
    public function grantable(): ScopeSet
    {
        return $this->grant->grantableOn($this->resourceServer);
    }
}
