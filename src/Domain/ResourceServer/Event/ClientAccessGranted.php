<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\ResourceServer\Event;

use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\DomainEvent;
use Clavia\Domain\Shared\ScopeSet;

/**
 * A machine client was granted access to an API, as itself, or its grant there was replaced.
 */
final readonly class ClientAccessGranted implements DomainEvent
{
    /**
     * @param Audience      $audience The API, by identifier.
     * @param ScopeSet|null $previous What the client held there before; null when it held no grant.
     */
    public function __construct(
        public ClientGrant $grant,
        public Audience $audience,
        public ?ScopeSet $previous = null,
    ) {
    }
}
