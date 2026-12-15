<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use Clavia\Domain\Shared\UuidId;

/**
 * A tenant's identifier (docs/design/multi-tenancy.md §4).
 *
 * The system tenant, which today's deployment became, has a fixed one: migration `0070_tenants`
 * inserts it, and every row that existed before tenants belongs to it.
 */
final readonly class TenantId extends UuidId
{
    /** The system tenant's id: a valid version 4 UUID that no generator returns in practice. */
    public const string SYSTEM = '00000000-0000-4000-8000-000000000000';

    public static function system(): self
    {
        return self::fromString(self::SYSTEM);
    }

    public function isSystem(): bool
    {
        return $this->value === self::SYSTEM;
    }
}
