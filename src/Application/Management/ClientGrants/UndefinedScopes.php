<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ClientGrants;

use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\Shared\ScopeSet;
use RuntimeException;

/**
 * A client grant naming scopes its API does not define: refused where the mistake is made, and pointed at
 * `/scopes` by the Management API.
 */
final class UndefinedScopes extends RuntimeException
{
    public static function on(ResourceServer $api, ScopeSet $undefined): self
    {
        return new self(sprintf("'%s' does not define: %s.", $api->identifier->value, $undefined->toString()));
    }
}
