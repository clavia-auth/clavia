<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Organizations;

use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;

/** What `PATCH /api/v1/organizations/{organization_id}` changes: what is null stays as it is. */
final readonly class OrganizationChanges
{
    public function __construct(
        public ?OrganizationName $name,
        public ?string $displayName,
        public ?OrganizationMetadata $metadata,
    ) {
    }
}
