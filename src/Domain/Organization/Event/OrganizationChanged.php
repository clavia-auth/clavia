<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Organization\Event;

use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Shared\DomainEvent;

/**
 * An organisation's name, display name or metadata changed: the fields touched, never their values.
 */
final readonly class OrganizationChanged implements DomainEvent
{
    /** @param list<string> $changed The Management API's names of the fields that changed. */
    public function __construct(
        public OrganizationId $organizationId,
        public array $changed,
    ) {
    }
}
