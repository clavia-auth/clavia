<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\ResourceServer\Event;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\DomainEvent;
use Clavia\Domain\Shared\ScopeSet;

/**
 * A client's grant on an API was removed: it may no longer ask that API for anything as itself, or, for a
 * user grant on an API that admits only granted applications, for people.
 */
final readonly class ClientAccessRevoked implements DomainEvent
{
    /**
     * @param Audience $audience The API, by identifier.
     * @param ScopeSet $previous What the client held there.
     */
    public function __construct(
        public ClientId $clientId,
        public ResourceServerId $resourceServerId,
        public Audience $audience,
        public ScopeSet $previous,
        public SubjectType $subject = SubjectType::Client,
    ) {
    }
}
