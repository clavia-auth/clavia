<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding\Event;

use Clavia\Domain\Shared\DomainEvent;
use Clavia\Domain\Tenancy\TenantId;

/** The tenant's look on its sign-in pages changed: which values, by their names in the Management API, never what. */
final readonly class BrandingChanged implements DomainEvent
{
    /** @param non-empty-list<non-empty-string> $fields */
    public function __construct(public TenantId $tenant, public array $fields)
    {
    }
}
